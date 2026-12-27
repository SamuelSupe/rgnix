//! Zero-dependency deterministic property-based testing, counterexample proofs,
//! and algorithmic microbenchmarks for `rgnix`.
//!
//! Configure via environment variables:
//! - `RGNIX_PROP_SEED`: u64 seed (default `0x7267_6e69_785f_7072`)
//! - `RGNIX_PROP_CASES`: iterations per property (default `256`)

pub mod agent_gateway_invariants;
pub mod bugfixes_invariants;
pub mod cache_buffering_upload;
pub mod config_script_xdp;
pub mod counterexamples;
pub mod deadlines_tls_observability;
pub mod defense_waf_honeypot_invariants;
pub mod http_validation;
pub mod k8s_controllers;
pub mod perf_benches;
pub mod pqc_wasm_invariants;
pub mod rollout_backend_traffic;
pub mod routing_gateway;
pub mod v08_invariants;
pub mod v104_bugfixes_invariants;
pub mod v105_audit_invariants;
pub mod v106_round2_invariants;
pub mod v107_round3_invariants;
pub mod v22_traffic_acme;

/// Deterministic SplitMix64 PRNG with zero external dependencies.
#[derive(Clone, Debug)]
pub struct Rng {
    state: u64,
}

impl Rng {
    pub fn from_env(salt: u64) -> Self {
        let base = std::env::var("RGNIX_PROP_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x7267_6e69_785f_7072);
        Self {
            state: base ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        }
    }

    pub fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % bound
    }

    pub fn range_u64(&mut self, low: u64, high_inclusive: u64) -> u64 {
        if low >= high_inclusive {
            return low;
        }
        let span = high_inclusive - low;
        if span == u64::MAX {
            self.next_u64()
        } else {
            low + (self.next_u64() % (span + 1))
        }
    }

    pub fn range_usize(&mut self, low: usize, high_inclusive: usize) -> usize {
        self.range_u64(low as u64, high_inclusive as u64) as usize
    }

    pub fn bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    pub fn chance(&mut self, num: usize, den: usize) -> bool {
        self.next_usize(den.max(1)) < num
    }

    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.next_usize(items.len())]
    }

    pub fn bytes(&mut self, min_len: usize, max_len: usize) -> Vec<u8> {
        let len = self.range_usize(min_len, max_len);
        (0..len).map(|_| (self.next_u64() & 0xff) as u8).collect()
    }

    pub fn ascii_string(&mut self, alphabet: &[u8], min_len: usize, max_len: usize) -> String {
        let len = self.range_usize(min_len, max_len);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            out.push(*self.pick(alphabet) as char);
        }
        out
    }
}

pub fn cases(default: usize) -> usize {
    std::env::var("RGNIX_PROP_CASES")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(default)
}

/// Trait for automatic counterexample shrinking on property failure.
pub trait Shrink: Clone + std::fmt::Debug {
    fn shrink(&self) -> Vec<Self> {
        Vec::new()
    }
}

impl Shrink for u64 {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if *self > 0 {
            out.push(0);
            if *self > 1 {
                out.push(*self / 2);
                out.push(*self - 1);
            }
        }
        out
    }
}

impl Shrink for usize {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if *self > 0 {
            out.push(0);
            if *self > 1 {
                out.push(*self / 2);
                out.push(*self - 1);
            }
        }
        out
    }
}

impl Shrink for String {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.is_empty() {
            return out;
        }
        out.push(String::new());
        let chars: Vec<char> = self.chars().collect();
        if chars.len() > 1 {
            out.push(chars[..chars.len() / 2].iter().collect());
            out.push(chars[chars.len() / 2..].iter().collect());
            for i in 0..chars.len().min(16) {
                let mut s = String::with_capacity(self.len());
                for (j, ch) in chars.iter().enumerate() {
                    if j != i {
                        s.push(*ch);
                    }
                }
                out.push(s);
            }
        }
        out
    }
}

impl<T: Shrink> Shrink for Vec<T> {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        if self.is_empty() {
            return out;
        }
        out.push(Vec::new());
        if self.len() > 1 {
            out.push(self[..self.len() / 2].to_vec());
            out.push(self[self.len() / 2..].to_vec());
            for i in 0..self.len().min(12) {
                let mut v = self.clone();
                v.remove(i);
                out.push(v);
            }
        }
        for i in 0..self.len().min(8) {
            for shrunk in self[i].shrink().into_iter().take(2) {
                let mut v = self.clone();
                v[i] = shrunk;
                out.push(v);
            }
        }
        out
    }
}

impl Shrink for bool {}
impl Shrink for u8 {}
impl Shrink for u16 {}
impl Shrink for u32 {}
impl Shrink for f64 {}

impl<A: Shrink, B: Shrink> Shrink for (A, B) {
    fn shrink(&self) -> Vec<Self> {
        let mut out = Vec::new();
        for a in self.0.shrink().into_iter().take(4) {
            out.push((a, self.1.clone()));
        }
        for b in self.1.shrink().into_iter().take(4) {
            out.push((self.0.clone(), b));
        }
        out
    }
}

impl<A: Shrink, B: Shrink, C: Shrink> Shrink for (A, B, C) {}

fn fnv1a(s: &str) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325u64;
    for &b in s.as_bytes() {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

/// Runs `iterations` generated inputs and shrinks the first failing counterexample.
pub fn forall<T: Shrink>(
    name: &str,
    iterations: usize,
    mut generator: impl FnMut(&mut Rng) -> T,
    mut prop: impl FnMut(&T) -> Result<(), String>,
) {
    let mut rng = Rng::from_env(fnv1a(name));
    for case in 0..iterations {
        let input = generator(&mut rng);
        if let Err(mut reason) = prop(&input) {
            let mut minimal = input;
            for _ in 0..64 {
                let mut improved = false;
                for candidate in minimal.shrink() {
                    if let Err(next_reason) = prop(&candidate) {
                        minimal = candidate;
                        reason = next_reason;
                        improved = true;
                        break;
                    }
                }
                if !improved {
                    break;
                }
            }
            panic!(
                "property `{name}` failed on case {case}/{iterations}\nminimal counterexample: {minimal:?}\nreason: {reason}"
            );
        }
    }
}
