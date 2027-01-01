use super::{CompiledScript, Compiler, PendingCompilation};
use anyhow::{Result, bail, ensure};
use std::{
    collections::{HashMap, VecDeque},
    sync::{Arc, Condvar, Mutex, Weak},
    time::{Duration, Instant},
};

pub(super) struct Queue {
    state: Mutex<State>,
    changed: Condvar,
}
#[derive(Default)]
struct State {
    jobs: VecDeque<Job>,
    pending: HashMap<[u8; 32], String>,
    budgets: HashMap<String, (Instant, u32)>,
}
struct Job {
    key: [u8; 32],
    source: Vec<u8>,
    wasm: bool,
}
impl Queue {
    pub fn start(compiler: Weak<Compiler>) -> Arc<Self> {
        let queue = Arc::new(Self {
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
        });
        let worker = queue.clone();
        std::thread::Builder::new()
            .name("rgnix-compiler".into())
            .spawn(move || {
                loop {
                    let mut state = worker.state.lock().unwrap_or_else(|e| e.into_inner());
                    while state.jobs.is_empty() {
                        if compiler.strong_count() == 0 {
                            return;
                        }
                        state = worker
                            .changed
                            .wait_timeout(state, Duration::from_secs(1))
                            .unwrap_or_else(|e| e.into_inner())
                            .0;
                    }
                    let job = state.jobs.pop_front().unwrap();
                    drop(state);
                    let Some(compiler) = compiler.upgrade() else {
                        return;
                    };
                    // Guarantee pending cleanup and wakeups even if Wasm parsing/JIT panics.
                    struct JobFinish<'a> {
                        worker: &'a Queue,
                        compiler: &'a Compiler,
                        key: [u8; 32],
                    }
                    impl Drop for JobFinish<'_> {
                        fn drop(&mut self) {
                            self.worker
                                .state
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .pending
                                .remove(&self.key);
                            self.worker.changed.notify_all();
                            self.compiler
                                .generation
                                .fetch_add(1, std::sync::atomic::Ordering::Release);
                            self.compiler.changed.notify_one();
                        }
                    }
                    let _finish = JobFinish {
                        worker: &worker,
                        compiler: &compiler,
                        key: job.key,
                    };
                    static WARM_CAP: std::sync::OnceLock<usize> = std::sync::OnceLock::new();
                    let warm_cap = *WARM_CAP.get_or_init(|| {
                        crate::runtime::env_parse_clamped(
                            "RGNIX_SCRIPT_COMPILE_PENDING_CAP",
                            128usize,
                            16,
                            4096,
                        )
                        .max(64)
                    });
                    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        compiler.from_bytes(&job.source, job.wasm)
                    })) {
                        Ok(Ok(script)) => {
                            let mut warm = compiler.warm.lock().unwrap_or_else(|e| e.into_inner());
                            warm.retain(|(at, _)| at.elapsed() < Duration::from_secs(30));
                            while warm.len() >= warm_cap {
                                warm.pop_front();
                            }
                            warm.push_back((Instant::now(), script));
                        }
                        Ok(Err(_)) => {}
                        Err(_) => {
                            log::error!("rgnix-compiler caught panic while compiling script");
                        }
                    }
                }
            })
            .expect("start compiler worker");
        queue
    }
    pub fn submit(
        &self,
        key: [u8; 32],
        namespace: &str,
        source: &[u8],
        wasm: bool,
        per_minute: u32,
    ) -> Result<()> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if state.pending.contains_key(&key) {
            return Ok(());
        }
        static PENDING_CAPS: std::sync::OnceLock<(usize, usize)> = std::sync::OnceLock::new();
        let &(pending_cap, ns_pending_cap) = PENDING_CAPS.get_or_init(|| {
            (
                crate::runtime::env_parse_clamped(
                    "RGNIX_SCRIPT_COMPILE_PENDING_CAP",
                    128usize,
                    16,
                    4096,
                ),
                crate::runtime::env_parse_clamped(
                    "RGNIX_SCRIPT_COMPILE_NS_PENDING_CAP",
                    2usize,
                    1,
                    64,
                ),
            )
        });
        ensure!(
            state.pending.len() < pending_cap,
            PendingCompilation("compiler queue is full; update will be retried")
        );
        ensure!(
            state
                .pending
                .values()
                .filter(|ns| ns.as_str() == namespace)
                .count()
                < ns_pending_cap,
            PendingCompilation("namespace compiler queue is full; update will be retried")
        );
        state
            .budgets
            .retain(|_, (at, _)| at.elapsed() < Duration::from_secs(60));
        ensure!(
            state.budgets.len() < 4096 || state.budgets.contains_key(namespace),
            PendingCompilation("compiler tenant budget capacity reached")
        );
        let budget = state
            .budgets
            .entry(namespace.into())
            .or_insert((Instant::now(), 0));
        ensure!(
            budget.1 < per_minute,
            PendingCompilation("namespace compilation rate exceeded; update will be retried")
        );
        budget.1 += 1;
        state.pending.insert(key, namespace.into());
        state.jobs.push_back(Job {
            key,
            source: source.to_vec(),
            wasm,
        });
        self.changed.notify_all();
        Ok(())
    }
    pub fn wait(&self, compiler: &Compiler, key: &[u8; 32]) -> Result<Arc<CompiledScript>> {
        static WAIT_MS: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
        let wait_ms = *WAIT_MS.get_or_init(|| {
            crate::runtime::env_parse_clamped("RGNIX_SCRIPT_COMPILE_WAIT_MS", 3000u64, 500, 60_000)
        });
        let deadline = Instant::now() + Duration::from_millis(wait_ms);
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(result) = compiler.cached(key)? {
                return result;
            }
            if !state.pending.contains_key(key) {
                bail!(PendingCompilation(
                    "compilation failed transiently; retry validation"
                ));
            }
            let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
                bail!(PendingCompilation("compilation pending; retry validation"));
            };
            state = self
                .changed
                .wait_timeout(state, remaining)
                .unwrap_or_else(|e| e.into_inner())
                .0;
        }
    }
}
