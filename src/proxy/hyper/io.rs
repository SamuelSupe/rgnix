use super::body::ResponseGuard;
use std::{
    collections::VecDeque,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::{Instant, Sleep},
};

static COARSE_ORIGIN: OnceLock<std::time::Instant> = OnceLock::new();
static COARSE_OFFSET_MS: AtomicU64 = AtomicU64::new(0);
static COARSE_UNIX_SECS: AtomicI64 = AtomicI64::new(0);
static COARSE_UNIX_MILLIS: AtomicU64 = AtomicU64::new(0);
static COARSE_TICKER: OnceLock<()> = OnceLock::new();
static COARSE_TICKER_ALIVE: AtomicBool = AtomicBool::new(false);

#[cold]
fn init_coarse_clock() -> std::time::Instant {
    let origin = *COARSE_ORIGIN.get_or_init(std::time::Instant::now);
    COARSE_TICKER.get_or_init(|| {
        let publish_date = || {
            if let Ok(d) = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
                let secs = d.as_secs();
                let millis = d.as_millis().min(u64::MAX as u128) as u64;
                hyper::ext::set_coarse_unix_secs(secs);
                COARSE_UNIX_SECS.store(secs as i64, Ordering::Relaxed);
                COARSE_UNIX_MILLIS.store(millis, Ordering::Relaxed);
            }
        };
        let tick_ms = crate::runtime::env_parse_clamped("RGNIX_COARSE_CLOCK_TICK_MS", 2u64, 1, 100);
        let sync_ms =
            crate::runtime::env_parse_clamped("RGNIX_COARSE_CLOCK_SYNC_MS", 32u64, tick_ms, 1000);
        let sync_every = (sync_ms / tick_ms).max(1) as u32;
        match std::thread::Builder::new()
            .name("rgnix-clock".into())
            .spawn(move || {
                let mut tick = 0u32;
                let mut last_ms = 0u64;
                loop {
                    std::thread::sleep(Duration::from_millis(tick_ms));
                    let ms = std::time::Instant::now()
                        .saturating_duration_since(origin)
                        .as_millis()
                        .min(u64::MAX as u128) as u64;
                    let delta = ms.saturating_sub(last_ms);
                    last_ms = ms;
                    COARSE_OFFSET_MS.store(ms, Ordering::Relaxed);
                    tick = tick.wrapping_add(1);
                    if tick >= sync_every {
                        tick = 0;
                        publish_date();
                    } else if delta > 0 {
                        COARSE_UNIX_MILLIS.fetch_add(delta, Ordering::Relaxed);
                    }
                }
            }) {
            Ok(_) => {
                publish_date();
                COARSE_TICKER_ALIVE.store(true, Ordering::Release);
            }
            Err(error) => {
                log::warn!("rgnix-clock thread spawn failed, falling back to exact clock: {error}");
                COARSE_TICKER_ALIVE.store(false, Ordering::Release);
            }
        }
    });
    origin
}

#[inline]
pub(crate) fn coarse_unix_secs() -> i64 {
    if COARSE_ORIGIN.get().is_none() {
        init_coarse_clock();
    }
    if COARSE_TICKER_ALIVE.load(Ordering::Acquire) {
        COARSE_UNIX_SECS.load(Ordering::Relaxed)
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64)
    }
}

#[inline]
pub(crate) fn coarse_unix_millis() -> u64 {
    if COARSE_ORIGIN.get().is_none() {
        init_coarse_clock();
    }
    if COARSE_TICKER_ALIVE.load(Ordering::Acquire) {
        COARSE_UNIX_MILLIS.load(Ordering::Relaxed)
    } else {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_millis().min(u64::MAX as u128) as u64)
    }
}

#[inline]
fn coarse_clock_from(
    alive: bool,
    origin: std::time::Instant,
    cached_ms: u64,
) -> (std::time::Instant, u64) {
    if alive {
        (origin, cached_ms)
    } else {
        let ms = std::time::Instant::now()
            .saturating_duration_since(origin)
            .as_millis()
            .min(u64::MAX as u128) as u64;
        (origin, ms)
    }
}

#[inline]
fn coarse_clock() -> (std::time::Instant, u64) {
    let origin = match COARSE_ORIGIN.get() {
        Some(origin) => *origin,
        None => init_coarse_clock(),
    };
    coarse_clock_from(
        COARSE_TICKER_ALIVE.load(Ordering::Acquire),
        origin,
        COARSE_OFFSET_MS.load(Ordering::Relaxed),
    )
}

#[inline]
fn coarse_offset_ms() -> u64 {
    coarse_clock().1
}

#[inline]
pub(super) fn coarse_now_std() -> std::time::Instant {
    if COARSE_ORIGIN.get().is_none() {
        init_coarse_clock();
    }
    if COARSE_TICKER_ALIVE.load(Ordering::Acquire) {
        let origin = *COARSE_ORIGIN.get().unwrap();
        origin + Duration::from_millis(COARSE_OFFSET_MS.load(Ordering::Relaxed))
    } else {
        std::time::Instant::now()
    }
}

#[derive(Clone, Debug)]
pub(super) struct CoarseHyperTimer;

struct CoarseSleep {
    inner: Pin<Box<Sleep>>,
    scheduled_at: std::time::Instant,
    sched_offset_ms: u64,
    coarse: bool,
}

impl Future for CoarseSleep {
    type Output = ();

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        self.inner.as_mut().poll(cx)
    }
}

impl hyper::rt::Sleep for CoarseSleep {}

impl hyper::rt::Timer for CoarseHyperTimer {
    fn sleep(&self, duration: Duration) -> Pin<Box<dyn hyper::rt::Sleep>> {
        let coarse = duration >= Duration::from_secs(1);
        let (deadline, sched_offset_ms) = if coarse {
            let (origin, now_ms) = coarse_clock();
            let target_ms = now_ms.saturating_add(
                (duration.as_millis().min(u64::MAX as u128) as u64).saturating_add(100),
            );
            (origin + Duration::from_millis(target_ms), target_ms)
        } else {
            (std::time::Instant::now() + duration, 0)
        };
        Box::pin(CoarseSleep {
            inner: Box::pin(tokio::time::sleep_until(Instant::from_std(deadline))),
            scheduled_at: deadline,
            sched_offset_ms,
            coarse,
        })
    }

    fn sleep_until(&self, deadline: std::time::Instant) -> Pin<Box<dyn hyper::rt::Sleep>> {
        let (origin, now_ms) = coarse_clock();
        let now = origin + Duration::from_millis(now_ms);
        let coarse = deadline.saturating_duration_since(now) >= Duration::from_secs(1);
        let (schedule, sched_offset_ms) = if coarse {
            let sched_ms = (deadline
                .saturating_duration_since(origin)
                .as_millis()
                .min(u64::MAX as u128) as u64)
                .saturating_add(100);
            (origin + Duration::from_millis(sched_ms), sched_ms)
        } else {
            (deadline, 0)
        };
        Box::pin(CoarseSleep {
            inner: Box::pin(tokio::time::sleep_until(Instant::from_std(schedule))),
            scheduled_at: schedule,
            sched_offset_ms,
            coarse,
        })
    }

    fn now(&self) -> std::time::Instant {
        coarse_now_std()
    }

    fn reset(&self, sleep: &mut Pin<Box<dyn hyper::rt::Sleep>>, new_deadline: std::time::Instant) {
        if let Some(mut sleep) = sleep.as_mut().downcast_mut_pin::<CoarseSleep>() {
            if sleep.coarse
                && new_deadline <= sleep.scheduled_at
                && sleep.scheduled_at.saturating_duration_since(new_deadline)
                    <= Duration::from_millis(100)
            {
                return;
            }
            let (origin, now_ms) = coarse_clock();
            let deadline_ms = new_deadline
                .saturating_duration_since(origin)
                .as_millis()
                .min(u64::MAX as u128) as u64;
            let coarse = deadline_ms.saturating_sub(now_ms) >= 1000;
            if coarse
                && sleep.coarse
                && sleep.sched_offset_ms >= deadline_ms
                && sleep.sched_offset_ms <= deadline_ms.saturating_add(100)
            {
                return;
            }
            let (schedule, sched_offset_ms) = if coarse {
                let sched_ms = deadline_ms.saturating_add(100);
                (origin + Duration::from_millis(sched_ms), sched_ms)
            } else {
                (new_deadline, 0)
            };
            sleep.scheduled_at = schedule;
            sleep.sched_offset_ms = sched_offset_ms;
            sleep.coarse = coarse;
            sleep.inner.as_mut().reset(Instant::from_std(schedule));
        } else {
            *sleep = self.sleep_until(new_deadline);
        }
    }
}

pub(super) const DELIVERY_TIMEOUT: u8 = 3;

#[inline]
pub(super) fn io_failure_error_type(code: u8) -> crate::error::ErrorType {
    match code {
        1 => crate::error::ErrorType::ReadTimedout,
        2 | DELIVERY_TIMEOUT => crate::error::ErrorType::WriteTimedout,
        _ => crate::error::ErrorType::ConnectionClosed,
    }
}

/// Lazily allocated HTTP/2 frame-monitoring counters so pure HTTP/1.1 connections
/// avoid 3 heap `Arc` allocations per accepted socket.
pub(crate) struct H2Shared {
    pub header_block: Arc<AtomicBool>,
    pub non_header_seen: Arc<AtomicBool>,
    pub stream_activity: Arc<AtomicU64>,
}

impl Default for H2Shared {
    fn default() -> Self {
        Self {
            header_block: Arc::new(AtomicBool::new(false)),
            non_header_seen: Arc::new(AtomicBool::new(false)),
            stream_activity: Arc::new(AtomicU64::new(0)),
        }
    }
}

pub(crate) struct Connection {
    pub admission: Option<Arc<super::admission::Lease>>,
    pub tls: bool,
    pub sni: Option<String>,
    pub tls_protocol: Option<&'static str>,
    pub tls_cipher: Option<&'static str>,
    pub tls_group: Option<&'static str>,
    pub tls_fast_seq: AtomicU64,
    pub tls_fast_not_before: AtomicI64,
    pub tls_fast_not_after: AtomicI64,
    pub proxy_address: Option<std::net::SocketAddr>,
    pub client_certificate: Option<Arc<dyn std::any::Any + Send + Sync>>,
    pub informational: Option<hyper::ext::SendInformational>,
    tunnel: Mutex<Vec<Tunnel>>,
    pending: Mutex<Pending>,
    has_pending: AtomicBool,
    delivery_active: AtomicBool,
    pub failure: Arc<AtomicU8>,
    h2: OnceLock<H2Shared>,
    pub read_timeout_ms: AtomicU64,
    pub write_timeout_ms: AtomicU64,
    pub multiplexed: AtomicBool,
    pub request_active: AtomicBool,
    read_waiting: AtomicBool,
    active_streams: AtomicUsize,
    read_waker: futures::task::AtomicWaker,
}
#[derive(Default)]
struct Pending {
    single: Option<ResponseGuard>,
    requests: VecDeque<ResponseGuard>,
    deadline: Option<Pin<Box<Sleep>>>,
}
impl Default for Connection {
    fn default() -> Self {
        Self {
            admission: None,
            tls: false,
            sni: None,
            tls_protocol: None,
            tls_cipher: None,
            tls_group: None,
            tls_fast_seq: AtomicU64::new(0),
            tls_fast_not_before: AtomicI64::new(0),
            tls_fast_not_after: AtomicI64::new(0),
            proxy_address: None,
            client_certificate: None,
            informational: None,
            tunnel: Mutex::new(Vec::new()),
            pending: Mutex::new(Pending::default()),
            has_pending: AtomicBool::new(false),
            delivery_active: AtomicBool::new(false),
            failure: Arc::new(AtomicU8::new(0)),
            h2: OnceLock::new(),
            read_timeout_ms: AtomicU64::new(60_000),
            write_timeout_ms: AtomicU64::new(60_000),
            multiplexed: AtomicBool::new(false),
            request_active: AtomicBool::new(false),
            read_waiting: AtomicBool::new(false),
            active_streams: AtomicUsize::new(0),
            read_waker: futures::task::AtomicWaker::new(),
        }
    }
}
impl Connection {
    #[inline]
    pub fn informational_inline(
        &self,
        filter: fn(&mut hyper::Response<()>),
    ) -> Option<hyper::ext::SendInformational> {
        self.informational
            .as_ref()
            .and_then(|sender| sender.current_inline(filter))
    }

    #[inline]
    pub fn informational_async(&self) -> Option<hyper::ext::SendInformational> {
        self.informational
            .as_ref()
            .and_then(hyper::ext::SendInformational::current_async)
    }

    #[inline]
    pub fn set_timeouts(&self, read: Duration, write: Duration) {
        let read_ms = read.as_millis().min(u64::MAX as u128) as u64;
        if self.read_timeout_ms.load(Ordering::Relaxed) != read_ms {
            self.read_timeout_ms.store(read_ms, Ordering::Relaxed);
        }
        let write_ms = write.as_millis().min(u64::MAX as u128) as u64;
        if self.write_timeout_ms.load(Ordering::Relaxed) != write_ms {
            self.write_timeout_ms.store(write_ms, Ordering::Relaxed);
        }
    }

    #[inline]
    pub(crate) fn h2_shared(&self) -> &H2Shared {
        self.h2.get_or_init(H2Shared::default)
    }

    #[inline]
    fn stream_activity_load(&self) -> u64 {
        self.h2
            .get()
            .map_or(0, |h2| h2.stream_activity.load(Ordering::Acquire))
    }

    #[inline]
    fn h2_header_block_load(&self) -> bool {
        self.h2
            .get()
            .is_some_and(|h2| h2.header_block.load(Ordering::Relaxed))
    }

    #[inline]
    fn h2_non_header_seen_load(&self) -> bool {
        self.h2
            .get()
            .is_some_and(|h2| h2.non_header_seen.load(Ordering::Relaxed))
    }

    pub fn start_stream(&self) {
        self.multiplexed.store(true, Ordering::Relaxed);
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        self.h2_shared()
            .stream_activity
            .fetch_add(1, Ordering::Release);
        self.read_waker.wake();
    }
    pub fn add_stream(&self) {
        self.active_streams.fetch_add(1, Ordering::Relaxed);
        self.h2_shared()
            .stream_activity
            .fetch_add(1, Ordering::Release);
        self.read_waker.wake();
    }
    pub fn finish_stream(&self, keepalive: Duration) {
        self.read_timeout_ms.store(
            keepalive.as_millis().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
        self.active_streams.fetch_sub(1, Ordering::Relaxed);
        self.h2_shared()
            .stream_activity
            .fetch_add(1, Ordering::Release);
        self.read_waker.wake();
    }
    pub fn set_tunnel(&self, task: tokio::task::JoinHandle<()>) {
        let mut tunnels = self.tunnel.lock().unwrap_or_else(|e| e.into_inner());
        tunnels.retain(|task| !task.0.is_finished());
        tunnels.push(Tunnel(task));
    }
    pub async fn wait_tunnel(&self) {
        loop {
            let tunnels =
                std::mem::take(&mut *self.tunnel.lock().unwrap_or_else(|e| e.into_inner()));
            if tunnels.is_empty() {
                break;
            }
            futures::future::join_all(tunnels.into_iter().map(|mut task| async move {
                let _ = (&mut task.0).await;
            }))
            .await;
        }
    }
    pub fn queue(&self, mut request: ResponseGuard) {
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let pending = &mut *pending;
        let failure = self.failure.load(Ordering::Relaxed);
        if failure != 0 {
            request.finish(false, failure);
            return;
        }
        if let Some(at) = request.deadline() {
            let at = Instant::from_std(at);
            match &mut pending.deadline {
                Some(timer) if at < timer.deadline() => timer.as_mut().reset(at),
                None => pending.deadline = Some(Box::pin(tokio::time::sleep_until(at))),
                _ => {}
            }
            self.delivery_active.store(true, Ordering::Release);
            self.read_waker.wake();
        }
        if pending.single.is_none() && pending.requests.is_empty() {
            pending.single = Some(request);
        } else {
            if let Some(prev) = pending.single.take() {
                pending.requests.push_back(prev);
            }
            pending.requests.push_back(request);
        }
        self.has_pending.store(true, Ordering::Release);
    }
    #[inline(always)]
    fn check_delivery(&self, cx: &mut Context<'_>) -> io::Result<()> {
        if self.failure.load(Ordering::Relaxed) == DELIVERY_TIMEOUT {
            return Err(io::ErrorKind::TimedOut.into());
        }
        if !self.delivery_active.load(Ordering::Relaxed) {
            return Ok(());
        }
        self.check_delivery_slow(cx)
    }
    #[cold]
    #[inline(never)]
    fn check_delivery_slow(&self, cx: &mut Context<'_>) -> io::Result<()> {
        if !self.delivery_active.load(Ordering::Acquire) {
            return Ok(());
        }
        let timed_out = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let pending = &mut *pending;
            if pending
                .deadline
                .as_mut()
                .is_some_and(|d| d.as_mut().poll(cx).is_ready())
            {
                // These bytes have entered the shared TCP/TLS output queue. Closing
                // the transport is the only way to stop an overdue final flush.
                self.failure.store(DELIVERY_TIMEOUT, Ordering::Relaxed);
                let now = std::time::Instant::now();
                for request in pending.single.iter_mut().chain(pending.requests.iter_mut()) {
                    if request.deadline().is_some_and(|d| d <= now) {
                        request.set_error(super::super::error(
                            504,
                            "response delivery deadline exceeded",
                        ));
                    }
                }
                let (single, requests) = self.take_pending(pending);
                Some((single, requests))
            } else {
                None
            }
        };
        if let Some((single, requests)) = timed_out {
            let failure = self.failure.load(Ordering::Relaxed);
            for mut request in single.into_iter().chain(requests) {
                request.finish(false, failure);
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "response delivery deadline exceeded",
            ));
        }
        Ok(())
    }
    #[inline]
    fn take_pending(
        &self,
        pending: &mut Pending,
    ) -> (Option<ResponseGuard>, VecDeque<ResponseGuard>) {
        let single = pending.single.take();
        let requests = std::mem::take(&mut pending.requests);
        pending.deadline = None;
        self.has_pending.store(false, Ordering::Release);
        if self.delivery_active.load(Ordering::Relaxed) {
            self.delivery_active.store(false, Ordering::Release);
        }
        (single, requests)
    }
    #[inline]
    fn finish_pending_request(&self, mut request: ResponseGuard) {
        if request.version() != http::Version::HTTP_2 {
            let ka_ms = request.keepalive().as_millis().min(u64::MAX as u128) as u64;
            if self.read_timeout_ms.load(Ordering::Relaxed) != ka_ms {
                self.read_timeout_ms.store(ka_ms, Ordering::Relaxed);
            }
            if self.request_active.load(Ordering::Relaxed) {
                self.request_active.store(false, Ordering::Relaxed);
            }
            if self.read_waiting.load(Ordering::Relaxed)
                && self.read_waiting.swap(false, Ordering::Relaxed)
            {
                self.read_waker.wake();
            }
        }
        request.finish(true, 0);
    }
    fn flushed(&self) {
        if !self.has_pending.load(Ordering::Acquire) {
            return;
        }
        let (single, requests) = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            self.take_pending(&mut pending)
        };
        for request in single.into_iter().chain(requests) {
            self.finish_pending_request(request);
        }
    }
    fn closed(&self) {
        if !self.has_pending.load(Ordering::Acquire)
            && !self.delivery_active.load(Ordering::Relaxed)
        {
            return;
        }
        let (single, requests, failure) = {
            let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
            let failure = self.failure.load(Ordering::Relaxed);
            let (single, requests) = self.take_pending(&mut pending);
            (single, requests, failure)
        };
        for mut request in single.into_iter().chain(requests) {
            request.finish(false, failure);
        }
    }
    #[cfg(target_os = "linux")]
    fn file_bytes(&self, length: usize) {
        if !self.has_pending.load(Ordering::Acquire) {
            return;
        }
        let mut pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let pending = &mut *pending;
        if let Some(guard) = pending.requests.back_mut().or(pending.single.as_mut()) {
            guard.add_response_bytes(length as u64);
        }
    }
}

struct Tunnel(tokio::task::JoinHandle<()>);
impl Drop for Tunnel {
    fn drop(&mut self) {
        self.0.abort();
    }
}

#[derive(Default)]
pub(super) struct Deadline {
    timer: Option<Pin<Box<Sleep>>>,
    active: bool,
    duration: Duration,
    coarse_until_ms: u64,
    coarse_sched_ms: u64,
    deadline_at: Option<Instant>,
    scheduled_at: Option<Instant>,
}
impl Deadline {
    #[inline]
    pub(super) fn clear(&mut self) {
        self.active = false;
        self.deadline_at = None;
    }

    #[inline]
    pub(super) fn arm(&mut self, duration: Duration) {
        if !self.active || self.duration != duration {
            self.duration = duration;
            if duration >= Duration::from_secs(1) {
                let dur_ms = duration.as_millis().min(u64::MAX as u128) as u64;
                self.coarse_until_ms = coarse_offset_ms().saturating_add(dur_ms);
            } else {
                self.deadline_at = Some(Instant::now() + duration);
            }
            self.active = true;
        }
    }

    #[inline]
    pub(super) fn restart(&mut self) {
        if self.active {
            if self.duration >= Duration::from_secs(1) {
                let dur_ms = self.duration.as_millis().min(u64::MAX as u128) as u64;
                self.coarse_until_ms = coarse_offset_ms().saturating_add(dur_ms);
            } else {
                self.deadline_at = Some(Instant::now() + self.duration);
            }
        }
    }

    #[inline]
    fn arm_timer(&mut self, schedule: Instant) {
        self.scheduled_at = Some(schedule);
        if let Some(timer) = &mut self.timer {
            timer.as_mut().reset(schedule);
        } else {
            self.timer = Some(Box::pin(tokio::time::sleep_until(schedule)));
        }
    }

    #[inline]
    pub(super) fn check(
        &mut self,
        cx: &mut Context<'_>,
        duration: Duration,
    ) -> Poll<io::Result<()>> {
        let coarse = duration >= Duration::from_secs(1);
        if coarse {
            let now_ms = coarse_offset_ms();
            if !self.active || self.duration != duration {
                self.duration = duration;
                let dur_ms = duration.as_millis().min(u64::MAX as u128) as u64;
                self.coarse_until_ms = now_ms.saturating_add(dur_ms);
                self.active = true;
            }
            let until_ms = self.coarse_until_ms;
            let reuse = self.timer.is_some()
                && self.coarse_sched_ms >= until_ms
                && self.coarse_sched_ms <= until_ms.saturating_add(100);
            if !reuse {
                let sched_ms = until_ms.saturating_add(100);
                self.coarse_sched_ms = sched_ms;
                self.arm_timer(Instant::from_std(
                    coarse_clock().0 + Duration::from_millis(sched_ms),
                ));
            }
        } else {
            if !self.active || self.duration != duration || self.deadline_at.is_none() {
                self.duration = duration;
                self.deadline_at = Some(Instant::now() + duration);
                self.active = true;
            }
            let until = self.deadline_at.unwrap();
            if !(self.timer.is_some() && self.scheduled_at.is_some_and(|prev| prev == until)) {
                self.coarse_sched_ms = 0;
                self.arm_timer(until);
            }
        }
        if self.timer.as_mut().unwrap().as_mut().poll(cx).is_ready() {
            let rescheduled = if coarse {
                let now_ms = coarse_offset_ms();
                (self.coarse_until_ms > now_ms).then(|| {
                    let sched_ms = self.coarse_until_ms.saturating_add(100);
                    self.coarse_sched_ms = sched_ms;
                    Instant::from_std(coarse_clock().0 + Duration::from_millis(sched_ms))
                })
            } else {
                self.deadline_at.filter(|&target| target > Instant::now())
            };
            if let Some(schedule) = rescheduled {
                self.arm_timer(schedule);
                if self.timer.as_mut().unwrap().as_mut().poll(cx).is_ready() {
                    self.coarse_sched_ms = 0;
                    self.scheduled_at = None;
                    return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
                }
                return Poll::Pending;
            }
            self.coarse_sched_ms = 0;
            self.scheduled_at = None;
            return Poll::Ready(Err(io::ErrorKind::TimedOut.into()));
        }
        Poll::Pending
    }
}

enum TrackedStream {
    Direct(super::tls::Stream),
    H2(Box<super::h2_headers::HeaderIo<super::tls::Stream>>),
}

impl TrackedStream {
    #[inline]
    fn inner(&self) -> &super::tls::Stream {
        match self {
            Self::Direct(s) => s,
            Self::H2(h) => &h.inner,
        }
    }

    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    #[inline]
    fn inner_mut(&mut self) -> &mut super::tls::Stream {
        match self {
            Self::Direct(s) => s,
            Self::H2(h) => &mut h.inner,
        }
    }

    #[inline]
    fn is_h2(&self) -> bool {
        matches!(self, Self::H2(h) if h.is_h2())
    }

    #[inline]
    fn in_header_block(&self) -> bool {
        matches!(self, Self::H2(h) if h.in_header_block())
    }

    #[inline]
    fn take_completed_header_block(&mut self) -> bool {
        match self {
            Self::Direct(_) => false,
            Self::H2(h) => h.take_completed_header_block(),
        }
    }

    #[inline]
    fn is_disabled(&self) -> bool {
        match self {
            Self::Direct(_) => true,
            Self::H2(h) => h.is_disabled(),
        }
    }
}

impl AsyncRead for TrackedStream {
    #[inline]
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_read(cx, buf),
            Self::H2(h) => Pin::new(h.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for TrackedStream {
    #[inline]
    fn is_write_vectored(&self) -> bool {
        match self {
            Self::Direct(s) => s.is_write_vectored(),
            Self::H2(h) => h.is_write_vectored(),
        }
    }
    #[inline]
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_write_vectored(cx, bufs),
            Self::H2(h) => Pin::new(h.as_mut()).poll_write_vectored(cx, bufs),
        }
    }
    #[inline]
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_write(cx, buf),
            Self::H2(h) => Pin::new(h.as_mut()).poll_write(cx, buf),
        }
    }
    #[inline]
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_flush(cx),
            Self::H2(h) => Pin::new(h.as_mut()).poll_flush(cx),
        }
    }
    #[inline]
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Self::Direct(s) => Pin::new(s).poll_shutdown(cx),
            Self::H2(h) => Pin::new(h.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(super) struct TrackedIo {
    stream: TrackedStream,
    state: Arc<Connection>,
    read: Deadline,
    write: Deadline,
    h2_only: bool,
    seen_stream_activity: u64,
}
impl TrackedIo {
    pub fn new(
        stream: super::tls::Stream,
        state: Arc<Connection>,
        header_timeout: Duration,
        h2_inspect: bool,
    ) -> Self {
        let h2_only = stream.h2();
        let seen_stream_activity = state.stream_activity_load();
        let stream = if h2_inspect {
            TrackedStream::H2(Box::new(super::h2_headers::HeaderIo::new(
                stream,
                header_timeout,
                Some(state.failure.clone()),
            )))
        } else {
            TrackedStream::Direct(stream)
        };
        Self {
            stream,
            state,
            read: Deadline::default(),
            write: Deadline::default(),
            h2_only,
            seen_stream_activity,
        }
    }
    #[inline]
    fn poll_write_pending<T>(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<T>> {
        self.state.read_waker.register(cx.waker());
        let timeout = Duration::from_millis(self.state.write_timeout_ms.load(Ordering::Relaxed));
        match self.write.check(cx, timeout) {
            Poll::Ready(Err(error)) => {
                self.state.failure.store(2, Ordering::Relaxed);
                Poll::Ready(Err(error))
            }
            _ => Poll::Pending,
        }
    }
    #[inline]
    fn finish_write_poll<T>(
        &mut self,
        cx: &mut Context<'_>,
        res: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        match res {
            Poll::Pending => self.poll_write_pending(cx),
            ready => {
                self.write.clear();
                ready
            }
        }
    }
    #[inline]
    fn is_h2(&self) -> bool {
        self.h2_only || self.state.multiplexed.load(Ordering::Relaxed) || self.stream.is_h2()
    }
}
impl AsyncRead for TrackedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.state.check_delivery(cx)?;
        let activity = self.state.stream_activity_load();
        if activity != self.seen_stream_activity {
            self.seen_stream_activity = activity;
            self.read.clear();
        }
        let before = buf.filled().len();
        match Pin::new(&mut self.stream).poll_read(cx, buf) {
            Poll::Pending => {
                let is_h2 = self.is_h2();
                // A quiet multiplexed connection may still have an active stream.
                // Stream deadlines enforce progress without resetting unrelated RPCs.
                // Gate `request_active` with `!is_h2` so stale H1 state can never disable H2 idle expiry.
                if (!is_h2 && self.state.request_active.load(Ordering::Relaxed))
                    || (is_h2 && self.state.active_streams.load(Ordering::Relaxed) > 0)
                {
                    self.state.read_waker.register(cx.waker());
                    self.state.read_waiting.store(true, Ordering::Relaxed);
                    self.read.clear();
                    return Poll::Pending;
                }
                if is_h2 && (self.stream.in_header_block() || self.state.h2_header_block_load()) {
                    // HeaderIo enforces client_header_timeout on in-progress HEADERS/CONTINUATION.
                    return Poll::Pending;
                }
                if self.state.read_waiting.load(Ordering::Relaxed) {
                    self.state.read_waiting.store(false, Ordering::Relaxed);
                }
                let timeout =
                    Duration::from_millis(self.state.read_timeout_ms.load(Ordering::Relaxed));
                let result = self.read.check(cx, timeout);
                if result.is_ready() {
                    self.state.failure.store(1, Ordering::Relaxed);
                }
                result
            }
            ready => {
                if self.state.read_waiting.load(Ordering::Relaxed) {
                    self.state.read_waiting.store(false, Ordering::Relaxed);
                }
                if self.is_h2() {
                    let completed_headers = self.stream.take_completed_header_block();
                    if self.state.active_streams.load(Ordering::Relaxed) > 0
                        || completed_headers
                        || self.state.h2_header_block_load()
                    {
                        self.read.clear();
                    } else if matches!(ready, Poll::Ready(Ok(())))
                        && buf.filled().len() > before
                        && !self.stream.in_header_block()
                        && (!self.stream.is_disabled() || self.state.h2_non_header_seen_load())
                    {
                        // Drive H2 idle/header expiry from application stream activity rather
                        // than raw TCP control/PING reads, and expire even under PING floods.
                        // When `self.stream.is_disabled()` (h2c upgrade with an outer HeaderIo),
                        // allow a fresh packet through to the outer HeaderIo first so a single-packet
                        // HEADERS+END_HEADERS is never falsely killed before observe() runs.
                        let timeout = Duration::from_millis(
                            self.state.read_timeout_ms.load(Ordering::Relaxed),
                        );
                        if let Poll::Ready(Err(err)) = self.read.check(cx, timeout) {
                            self.state.failure.store(1, Ordering::Relaxed);
                            return Poll::Ready(Err(err));
                        }
                    }
                } else {
                    self.read.clear();
                }
                ready
            }
        }
    }
}
impl AsyncWrite for TrackedIo {
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.state.check_delivery(cx)?;
        let res = Pin::new(&mut self.stream).poll_write_vectored(cx, bufs);
        self.finish_write_poll(cx, res)
    }
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.state.check_delivery(cx)?;
        let res = Pin::new(&mut self.stream).poll_write(cx, buf);
        self.finish_write_poll(cx, res)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.check_delivery(cx)?;
        let res = Pin::new(&mut self.stream).poll_flush(cx);
        let result = self.finish_write_poll(cx, res);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.state.flushed();
        }
        result
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.state.check_delivery(cx)?;
        let res = Pin::new(&mut self.stream).poll_shutdown(cx);
        self.finish_write_poll(cx, res)
    }
}
impl Drop for TrackedIo {
    fn drop(&mut self) {
        if self.state.failure.load(Ordering::Relaxed) == DELIVERY_TIMEOUT {
            self.stream.inner().reset_on_drop();
        }
        self.state.closed();
    }
}

impl hyper::rt::Read for TrackedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        hyper::rt::Read::poll_read(
            Pin::new(&mut hyper_util::rt::TokioIo::new(self.get_mut())),
            cx,
            buf,
        )
    }
}
impl hyper::rt::Write for TrackedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write(self, cx, buf)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        AsyncWrite::poll_write_vectored(self, cx, buf)
    }
    fn is_write_vectored(&self) -> bool {
        AsyncWrite::is_write_vectored(self)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_flush(self, cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        AsyncWrite::poll_shutdown(self, cx)
    }
    #[cfg(target_os = "linux")]
    fn poll_sendfile(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        file: &std::fs::File,
        offset: u64,
        length: usize,
    ) -> Poll<io::Result<usize>> {
        use std::os::fd::AsRawFd;
        self.state.check_delivery(cx)?;
        #[cfg(feature = "io-uring")]
        if matches!(self.stream.inner(), super::tls::Stream::PlainUring(_)) {
            let mut off: libc::off_t = offset
                .try_into()
                .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
            loop {
                let flush_or_poll = {
                    let super::tls::Stream::PlainUring(socket) = self.stream.inner_mut() else {
                        unreachable!()
                    };
                    socket.poll_flush_inflight(cx)
                };
                match flush_or_poll {
                    Poll::Pending => return self.poll_write_pending(cx),
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                    Poll::Ready(Ok(())) => {}
                }
                let sock_fd = {
                    let super::tls::Stream::PlainUring(socket) = self.stream.inner() else {
                        unreachable!()
                    };
                    socket.as_raw_fd()
                };
                let n = unsafe { libc::sendfile(sock_fd, file.as_raw_fd(), &mut off, length) };
                if n >= 0 {
                    self.write.clear();
                    self.state.file_bytes(n as usize);
                    return Poll::Ready(Ok(n as usize));
                }
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                if err.kind() == io::ErrorKind::WouldBlock {
                    let wait = {
                        let super::tls::Stream::PlainUring(socket) = self.stream.inner_mut() else {
                            unreachable!()
                        };
                        socket.poll_write_ready(cx)
                    };
                    match wait {
                        Poll::Pending => return self.poll_write_pending(cx),
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Ready(Ok(())) => continue,
                    }
                }
                return Poll::Ready(Err(err));
            }
        }
        loop {
            let ready = {
                let super::tls::Stream::Plain(socket) = self.stream.inner() else {
                    return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
                };
                socket.poll_write_ready(cx)
            };
            match ready {
                Poll::Pending => return self.poll_write_pending(cx),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) => {}
            }
            let result = {
                let super::tls::Stream::Plain(socket) = self.stream.inner() else {
                    return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
                };
                socket.try_io(tokio::io::Interest::WRITABLE, || {
                    let mut offset: libc::off_t = offset
                        .try_into()
                        .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
                    // The file and socket remain owned for this call; sendfile advances only
                    // the local offset, preserving the shared descriptor's seek position.
                    let n = unsafe {
                        libc::sendfile(socket.as_raw_fd(), file.as_raw_fd(), &mut offset, length)
                    };
                    if n < 0 {
                        Err(io::Error::last_os_error())
                    } else {
                        Ok(n as usize)
                    }
                })
            };
            match result {
                Ok(n) => {
                    self.write.clear();
                    self.state.file_bytes(n);
                    return Poll::Ready(Ok(n));
                }
                // Readiness cleared by try_io; loop so poll_write_ready re-arms or retries immediately.
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn coarse_clock_falls_back_to_exact_instant_when_ticker_dead() {
        let origin = std::time::Instant::now();
        std::thread::sleep(Duration::from_millis(20));
        // When ticker is alive, returns cached offset directly.
        assert_eq!(coarse_clock_from(true, origin, 7).1, 7);
        // When ticker spawn failed (alive == false), must compute live elapsed ms instead of 0.
        let elapsed_ms = coarse_clock_from(false, origin, 0).1;
        assert!(
            elapsed_ms >= 15,
            "dead clock ticker must fall back to Instant::now(), got {elapsed_ms}ms"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_subsecond_and_coarse_transitions_never_starve_or_fire_prematurely() {
        let mut d = Deadline::default();
        // Sub-second deadline fires cleanly at timeout without premature fire.
        let res = tokio::time::timeout(
            Duration::from_millis(60),
            futures::future::poll_fn(|cx| d.check(cx, Duration::from_millis(50))),
        )
        .await
        .expect("50ms deadline must fire within 60ms");
        assert_eq!(res.unwrap_err().kind(), io::ErrorKind::TimedOut);

        // Switching duration from sub-second to coarse (>= 1s) and clearing resets cleanly.
        d.clear();
        d.arm(Duration::from_millis(40));
        d.restart();
        let res2 = tokio::time::timeout(
            Duration::from_millis(60),
            futures::future::poll_fn(|cx| d.check(cx, Duration::from_millis(40))),
        )
        .await
        .expect("restarted 40ms deadline must fire");
        assert_eq!(res2.unwrap_err().kind(), io::ErrorKind::TimedOut);
    }
}
