pub mod gossip;
pub mod rls;

use crate::script::RequestData;
use anyhow::{Result, anyhow, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, hash_map::Entry, hash_map::RandomState};
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, atomic::Ordering::*, atomic::*};
use std::{borrow::Cow, cell::RefCell, time::*};

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum FailureMode {
    Open,
    Closed,
    #[default]
    Local,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ExternalRateLimit {
    pub endpoint: String,
    pub domain: String,
    pub timeout: Duration,
    pub failure: FailureMode,
    pub key: Key,
    pub descriptor_key: String,
    pub headers_passthrough: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_pem: Option<String>,
}

pub(crate) fn k8s_cluster_domain() -> String {
    ["RGNIX_K8S_CLUSTER_DOMAIN", "KUBERNETES_CLUSTER_DOMAIN"]
        .into_iter()
        .find_map(|var| std::env::var(var).ok())
        .map(|raw| raw.trim().trim_matches('.').to_ascii_lowercase())
        .filter(|dom| {
            !dom.is_empty()
                && dom.len() <= 253
                && dom.split('.').all(crate::tenancy::namespace_name)
        })
        .unwrap_or_else(|| "cluster.local".to_owned())
}

impl ExternalRateLimit {
    pub fn parse_args(args: &[&str]) -> Result<Self> {
        Self::parse_args_with_base(args, None)
    }
    pub fn parse_args_with_base(args: &[&str], base: Option<&std::path::Path>) -> Result<Self> {
        ensure!(args.len() >= 2, "external rate limit needs ENDPOINT");
        let (mut domain, mut timeout) = (String::new(), Duration::from_millis(50));
        let (mut failure, mut key) = (FailureMode::Local, Key::Ip);
        let (mut desc, mut headers_passthrough, mut ca_pem) = (None, true, None);
        for arg in &args[1..] {
            let (k, v) = arg.split_once('=').ok_or_else(|| anyhow!("bad {arg}"))?;
            match k {
                "domain" => domain = v.into(),
                "timeout" => timeout = crate::config::duration(v)?,
                "failure" => {
                    failure = match v {
                        "open" => FailureMode::Open,
                        "closed" => FailureMode::Closed,
                        "local" => FailureMode::Local,
                        _ => bail!("failure expects open, closed or local"),
                    }
                }
                "key" => key = Key::parse(v)?,
                "descriptor" => desc = Some(v.into()),
                "headers" => {
                    ensure!(matches!(v, "on" | "true" | "off" | "false"), "bad headers");
                    headers_passthrough = matches!(v, "on" | "true");
                }
                "ca_file" => {
                    let dir = base.ok_or_else(|| anyhow!("ca_file needs standalone"))?;
                    let b = crate::controls::read_bounded(&dir.join(v), 1024 * 1024)?;
                    ca_pem = Some(String::from_utf8(b).map_err(|_| anyhow!("bad CA"))?);
                }
                _ => bail!("unknown external rate-limit option {arg}"),
            }
        }
        let policy = Self {
            endpoint: args[0].into(),
            domain,
            timeout,
            failure,
            descriptor_key: desc.unwrap_or_else(|| key.default_descriptor_key()),
            key,
            headers_passthrough,
            ca_pem,
        };
        policy.validate()?;
        Ok(policy)
    }
    fn parse_endpoint_urls(&self) -> Result<Vec<(&str, url::Url)>> {
        self.endpoint
            .split(',')
            .map(str::trim)
            .filter(|r| !r.is_empty())
            .map(|r| {
                Ok((
                    r,
                    url::Url::parse(r).map_err(|e| anyhow!("bad `{r}`: {e}"))?,
                ))
            })
            .collect()
    }
    pub fn endpoints(&self) -> Result<Vec<http::Uri>> {
        let raw_list = self.parse_endpoint_urls()?;
        ensure!((1..=16).contains(&raw_list.len()), "needs 1..=16 endpoints");
        let (mut out, mut exp) = (Vec::with_capacity(raw_list.len()), None);
        for (raw, u) in raw_list {
            let cl = u.username().is_empty() && u.password().is_none() && u.fragment().is_none();
            let ok = matches!(u.scheme(), "http" | "https") && u.host().is_some() && cl;
            ensure!(ok && u.query().is_none(), "bad endpoint");
            let uri: http::Uri = raw.parse().map_err(|e| anyhow!("bad URI `{raw}`: {e}"))?;
            let sc = match uri.scheme_str() {
                Some("http") => false,
                Some("https") => true,
                _ => bail!("expected http(s)://"),
            };
            ensure!(*exp.get_or_insert(sc) == sc, "mixed endpoint schemes");
            out.push(uri);
        }
        Ok(out)
    }
    fn configured_k8s_cluster_domain() -> &'static str {
        static DOMAIN: OnceLock<String> = OnceLock::new();
        DOMAIN
            .get_or_init(|| {
                ["RGNIX_K8S_CLUSTER_DOMAIN", "KUBERNETES_CLUSTER_DOMAIN"]
                    .into_iter()
                    .find_map(|var| std::env::var(var).ok())
                    .map(|raw| raw.trim().trim_matches('.').to_ascii_lowercase())
                    .filter(|dom| {
                        !dom.is_empty()
                            && dom.len() <= 253
                            && dom.split('.').all(crate::tenancy::namespace_name)
                    })
                    .unwrap_or_else(|| "cluster.local".to_owned())
            })
            .as_str()
    }

    pub(crate) fn parse_k8s_service_dns_with_domain(
        dom: &str,
        cluster_domain: &str,
    ) -> Result<(String, String)> {
        const BLK: &[&str] = &[
            "localhost",
            "metadata",
            "metadata.goog",
            "metadata.google.internal",
            "instance-data",
        ];
        let low = dom.trim_end_matches('.').to_ascii_lowercase();
        ensure!(
            !BLK.contains(&low.as_str()),
            "endpoint `{dom}` is forbidden in Kubernetes"
        );
        let cluster_norm = cluster_domain.trim().trim_matches('.').to_ascii_lowercase();
        let cluster_labels: Vec<&str> = cluster_norm.split('.').filter(|s| !s.is_empty()).collect();
        let labels: Vec<&str> = low.split('.').collect();
        let (svc, target_ns) = match labels.as_slice() {
            [svc, ns] | [svc, ns, "svc"] => (*svc, *ns),
            [svc, ns, "svc", rest @ ..]
                if !cluster_labels.is_empty() && rest == cluster_labels.as_slice() =>
            {
                (*svc, *ns)
            }
            _ => bail!(
                "Kubernetes endpoint `{dom}` must use Service DNS (<service>.<namespace>[.svc[.{cluster_norm}]])"
            ),
        };
        ensure!(
            crate::tenancy::namespace_name(svc) && crate::tenancy::namespace_name(target_ns),
            "Kubernetes endpoint `{dom}` has invalid Service or namespace label"
        );
        let forbidden = target_ns == "localhost"
            || svc == "localhost"
            || target_ns == "kube-system"
            || (svc == "kubernetes" && target_ns == "default");
        ensure!(!forbidden, "endpoint `{dom}` is forbidden in Kubernetes");
        Ok((svc.to_owned(), target_ns.to_owned()))
    }

    fn parse_k8s_service_dns(dom: &str) -> Result<(String, String)> {
        Self::parse_k8s_service_dns_with_domain(dom, Self::configured_k8s_cluster_domain())
    }
    fn check_k8s(
        &self,
        ns: Option<&str>,
        mut allow_cross_ns: impl FnMut(&str, &str) -> bool,
    ) -> Result<()> {
        for (_, u) in self.parse_endpoint_urls()? {
            let Some(url::Host::Domain(dom)) = u.host() else {
                bail!("Kubernetes endpoint must use DNS Service hostname");
            };
            let (svc, target_ns) = Self::parse_k8s_service_dns(dom)?;
            if let Some(owner_ns) = ns
                && target_ns != owner_ns
            {
                ensure!(
                    allow_cross_ns(&target_ns, &svc),
                    "endpoint `{dom}` crosses namespace `{owner_ns}` without ReferenceGrant"
                );
            }
        }
        Ok(())
    }
    pub fn validate_kubernetes(&self) -> Result<()> {
        self.check_k8s(None, |_, _| false)
    }
    pub fn validate_kubernetes_namespace(&self, ns: &str) -> Result<()> {
        self.check_k8s(Some(ns), |_, _| false)
    }
    pub fn validate_kubernetes_with_grant(
        &self,
        ns: &str,
        allow_cross_ns: impl FnMut(&str, &str) -> bool,
    ) -> Result<()> {
        self.check_k8s(Some(ns), allow_cross_ns)
    }
    pub fn k8s_service_targets(&self) -> Result<Vec<(String, String)>> {
        let mut out = Vec::new();
        for (_, u) in self.parse_endpoint_urls()? {
            let Some(url::Host::Domain(dom)) = u.host() else {
                bail!("Kubernetes endpoint must use DNS Service hostname");
            };
            let (svc, target_ns) = Self::parse_k8s_service_dns(dom)?;
            out.push((target_ns, svc));
        }
        Ok(out)
    }
    pub fn validate_kubernetes_services(
        &self,
        mut is_external_name: impl FnMut(&str, &str) -> bool,
    ) -> Result<()> {
        for (target_ns, svc) in self.k8s_service_targets()? {
            ensure!(
                !is_external_name(&target_ns, &svc),
                "Kubernetes ExternalName Service `{target_ns}/{svc}` is forbidden for external rate limit"
            );
        }
        Ok(())
    }
    /// Rewrites 2/3-label Kubernetes Service DNS hostnames (`<svc>.<ns>`, `<svc>.<ns>.svc`,
    /// `<svc>.<ns>.svc.<cluster_domain>`) to canonical trailing-dot FQDNs so `/etc/resolv.conf`
    /// search-domain fallthrough cannot reach public TLDs (e.g. `.app`, `.dev`, `.io`).
    pub fn normalize_kubernetes_endpoints(&mut self) -> Result<()> {
        let cluster_domain = Self::configured_k8s_cluster_domain();
        let parsed = self.parse_endpoint_urls()?;
        let mut normalized = Vec::with_capacity(parsed.len());
        for (_, u) in parsed {
            let Some(url::Host::Domain(dom)) = u.host() else {
                bail!("Kubernetes endpoint must use DNS Service hostname");
            };
            let (svc, target_ns) = Self::parse_k8s_service_dns_with_domain(dom, cluster_domain)?;
            let fqdn = format!("{svc}.{target_ns}.svc.{cluster_domain}.");
            let port = u.port().map(|p| format!(":{p}")).unwrap_or_default();
            let path = if u.path() == "/" { "" } else { u.path() };
            normalized.push(format!("{}://{fqdn}{port}{path}", u.scheme()));
        }
        self.endpoint = normalized.join(",");
        Ok(())
    }
    pub fn validate(&self) -> Result<()> {
        let uris = self.endpoints()?;
        if let Some(pem) = &self.ca_pem {
            ensure!(uris[0].scheme_str() == Some("https"), "CA needs https");
            let cs = crate::crypto::parse_pem_certificates(pem.as_bytes())?;
            ensure!(!cs.is_empty(), "empty CA");
        }
        let ok = (1..=128).contains(&self.domain.len());
        let ok = ok && (1..=128).contains(&self.descriptor_key.len());
        let ok = ok && (Duration::from_millis(5)..=Duration::from_secs(5)).contains(&self.timeout);
        ensure!(ok, "bad ext rl");
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Policy {
    pub rate: Option<Rate>,
    pub concurrency: Option<Concurrency>,
    #[serde(default)]
    pub external_rate: Option<ExternalRateLimit>,
}
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "lowercase")]
pub enum RateScope {
    #[default]
    Local,
    Gossip,
}
impl RateScope {
    pub fn parse(raw: &str) -> Result<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" => Ok(Self::Local),
            "gossip" => Ok(Self::Gossip),
            other => bail!("unsupported rate scope `{other}`"),
        }
    }
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Rate {
    pub per_second: u32,
    pub burst: u32,
    pub key: Key,
    #[serde(default)]
    pub scope: RateScope,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Concurrency {
    pub limit: u32,
    pub key: Key,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum Key {
    Route,
    Ip,
    Header(String),
    Cookie(String),
    Claim(String),
}
impl Key {
    pub fn parse(value: &str) -> Result<Self> {
        match value {
            "route" => Ok(Self::Route),
            "ip" => Ok(Self::Ip),
            _ => {
                let (k, v) = value.split_once(':').ok_or_else(|| anyhow!("bad key"))?;
                ensure!((1..=128).contains(&v.len()), "invalid key name");
                Ok(match k {
                    "header" => {
                        http::header::HeaderName::from_bytes(v.as_bytes())?;
                        Self::Header(v.to_ascii_lowercase())
                    }
                    "cookie" => Self::Cookie(v.into()),
                    "jwt" => Self::Claim(v.into()),
                    _ => bail!("unsupported key kind {k}"),
                })
            }
        }
    }
    pub fn default_descriptor_key(&self) -> String {
        match self {
            Self::Route => "route_key".into(),
            Self::Ip => "remote_address".into(),
            Self::Header(n) => format!("header_{}", n.replace('-', "_")),
            Self::Cookie(n) => format!("cookie_{n}"),
            Self::Claim(n) => format!("jwt_{n}"),
        }
    }
    pub fn value(&self, req: &RequestData, claims: &Claims) -> String {
        self.value_ref(req, claims).into_owned()
    }
    pub(crate) fn value_ref<'a>(&self, req: &'a RequestData, claims: &'a Claims) -> Cow<'a, str> {
        Cow::Borrowed(match self {
            Self::Route => "",
            Self::Ip => &req.remote_addr,
            Self::Header(n) => req.headers.get(n).unwrap_or(""),
            Self::Claim(n) => claims.get(n).map_or("", String::as_str),
            Self::Cookie(n) => req.headers.cookie(n).unwrap_or(""),
        })
    }
    #[inline]
    fn tag_and_sel(&self) -> (u8, &str) {
        match self {
            Self::Route => (0, ""),
            Self::Ip => (1, ""),
            Self::Header(n) => (2, n),
            Self::Cookie(n) => (3, n),
            Self::Claim(n) => (4, n),
        }
    }
}
impl Policy {
    pub fn phase(&self, pre_auth: bool) -> Self {
        let p = |k: &Key| matches!(k, Key::Ip | Key::Route) == pre_auth;
        Self {
            rate: self.rate.clone().filter(|r| p(&r.key)),
            concurrency: self.concurrency.clone().filter(|c| p(&c.key)),
            external_rate: self.external_rate.clone().filter(|r| p(&r.key)),
        }
    }
    pub fn local_only(&self) -> Self {
        Self {
            external_rate: None,
            ..self.clone()
        }
    }
    pub fn concurrency_only(&self) -> Self {
        Self {
            rate: None,
            external_rate: None,
            ..self.clone()
        }
    }
    pub fn validate(&self) -> Result<()> {
        let ok = |v: u32| (1..=1_000_000).contains(&v);
        let ro = self
            .rate
            .as_ref()
            .is_none_or(|r| ok(r.per_second) && ok(r.burst));
        ensure!(
            ro && self.concurrency.as_ref().is_none_or(|c| ok(c.limit)),
            "bad limit"
        );
        self.external_rate
            .as_ref()
            .map_or(Ok(()), ExternalRateLimit::validate)
    }
}

type Claims = BTreeMap<String, String>;
type LimRes = std::result::Result<Option<Permit>, u16>;
type BucketKey = (u64, u64);
#[derive(Default)]
pub(super) struct BucketKeyHasher(u64);
impl Hasher for BucketKeyHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = self.0.wrapping_mul(0x1000_0000_01b3) ^ u64::from(b);
        }
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0 ^= i;
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}
type BucketMap = HashMap<BucketKey, Bucket, BuildHasherDefault<BucketKeyHasher>>;

fn hash_bucket_key(route: &str, kind: u8, policy: &Policy, value: &str) -> BucketKey {
    static STATES: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    let (s1, s2) = STATES.get_or_init(|| (RandomState::new(), RandomState::new()));
    let feed = |h: &mut std::collections::hash_map::DefaultHasher| {
        (route, 0u8, kind).hash(h);
        match (kind, &policy.rate, &policy.concurrency) {
            (2, Some(r), _) => {
                let (t, s) = r.key.tag_and_sel();
                (1u8, r.per_second, r.burst, t, s).hash(h);
            }
            (1, _, Some(c)) => {
                let (t, s) = c.key.tag_and_sel();
                (2u8, c.limit, t, s).hash(h);
            }
            _ => 0u8.hash(h),
        }
        (0u8, value).hash(h);
    };
    let (mut h1, mut h2) = (s1.build_hasher(), s2.build_hasher());
    feed(&mut h1);
    feed(&mut h2);
    (h1.finish(), h2.finish())
}

#[inline(always)]
fn sip_round(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13) ^ v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16) ^ v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21) ^ v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17) ^ v[2];
    v[2] = v[2].rotate_left(32);
}
#[inline]
fn siphash24_128(k0: u64, k1: u64, groups: &[&[&[u8]]]) -> BucketKey {
    let mut v = [
        k0 ^ 0x736f_6d65_7073_6575,
        k1 ^ 0x646f_7261_6e64_6f6d ^ 0xee,
        k0 ^ 0x6c79_6765_6e65_7261,
        k1 ^ 0x7465_6462_7974_6573,
    ];
    let step = |v: &mut [u64; 4], m: u64| {
        v[3] ^= m;
        sip_round(v);
        sip_round(v);
        v[0] ^= m;
    };
    let (mut buf, mut blen, mut tlen) = (0u64, 0usize, 0usize);
    for &g in groups {
        for &part in g {
            tlen = tlen.wrapping_add(part.len());
            for &b in part {
                buf |= u64::from(b) << (blen * 8);
                blen += 1;
                if blen == 8 {
                    step(&mut v, buf);
                    (buf, blen) = (0, 0);
                }
            }
        }
    }
    step(&mut v, buf | (((tlen & 0xff) as u64) << 56));
    v[2] ^= 0xee;
    (0..4).for_each(|_| sip_round(&mut v));
    let h0 = v[0] ^ v[1] ^ v[2] ^ v[3];
    v[1] ^= 0xdd;
    (0..4).for_each(|_| sip_round(&mut v));
    (h0, v[0] ^ v[1] ^ v[2] ^ v[3])
}

const DEFAULT_GOSSIP_K0: u64 = 0x7267_6e69_785f_7267;
const DEFAULT_GOSSIP_K1: u64 = 0x6c31_5f62_7563_6b65;
#[derive(Clone, Copy)]
struct GkSlot((u64, u64), (u32, u32, u8), [u8; 4], [u8; 64], BucketKey);
const GK_EMPTY: GkSlot = GkSlot((0, 0), (0, 0, 0), [0, 255, 0, 0], [0; 64], (0, 0));
thread_local! { static GK_CACHE: RefCell<[GkSlot; 64]> = const { RefCell::new([GK_EMPTY; 64]) }; }

/// Deterministic 128-bit cross-replica keyed bucket key for `scope=gossip` rate limits.
#[inline]
pub(crate) fn hash_gossip_bucket_key_scoped(
    k0: u64,
    k1: u64,
    ns: Option<&str>,
    route: &str,
    rate: &Rate,
    val: &str,
) -> BucketKey {
    let (tag, sel) = rate.key.tag_and_sel();
    let (nb, rb) = (ns.unwrap_or("").as_bytes(), route.as_bytes());
    let (sb, vb) = (sel.as_bytes(), val.as_bytes());
    let tot = nb.len() + rb.len() + sb.len() + vb.len();
    if tot <= 64 {
        let p = (
            rate.per_second,
            rate.burst,
            tag | (u8::from(ns.is_some()) << 7),
        );
        let lens = [
            nb.len() as u8,
            rb.len() as u8,
            sb.len() as u8,
            vb.len() as u8,
        ];
        let (o1, o2, o3) = (
            nb.len(),
            nb.len() + rb.len(),
            nb.len() + rb.len() + sb.len(),
        );
        let last = vb.last().copied().unwrap_or(0) as usize;
        let prev = if vb.len() > 1 {
            vb[vb.len() - 2] as usize
        } else {
            0
        };
        let idx = (vb.len() ^ last ^ (prev << 2) ^ (rb.len() << 3)) & 63;
        let hit = GK_CACHE.with(|c| {
            let s = &c.borrow()[idx];
            let m = s.0 == (k0, k1) && s.1 == p && s.2 == lens;
            let e = m && &s.3[o1..o2] == rb && &s.3[o3..tot] == vb;
            (e && &s.3[..o1] == nb && &s.3[o2..o3] == sb).then_some(s.4)
        });
        if let Some(h) = hit {
            return h;
        }
        let out = compute_gossip_key(k0, k1, ns, route, rate, val);
        GK_CACHE.with(|c| {
            let s = &mut c.borrow_mut()[idx];
            (s.0, s.1, s.2, s.4) = ((k0, k1), p, lens, out);
            s.3[..o1].copy_from_slice(nb);
            s.3[o1..o2].copy_from_slice(rb);
            s.3[o2..o3].copy_from_slice(sb);
            s.3[o3..tot].copy_from_slice(vb);
        });
        return out;
    }
    compute_gossip_key(k0, k1, ns, route, rate, val)
}
#[cold]
fn compute_gossip_key(
    k0: u64,
    k1: u64,
    ns: Option<&str>,
    route: &str,
    r: &Rate,
    val: &str,
) -> BucketKey {
    let be = |n: usize| (n as u32).to_be_bytes();
    let (tag, sel) = r.key.tag_and_sel();
    let (rb, sb, vb) = (route.as_bytes(), sel.as_bytes(), val.as_bytes());
    let (rl, sl, vl) = (be(rb.len()), be(sb.len()), be(vb.len()));
    let (rps, bst, tb) = (r.per_second.to_be_bytes(), r.burst.to_be_bytes(), [tag]);
    let nl = be(ns.map_or(0, str::len));
    let hdr: &[&[u8]] = match ns {
        Some(n) => &[b"rgnix:rgl1:ns", &nl, n.as_bytes()],
        None => &[b"rgnix:rgl1:p"],
    };
    let tail: &[&[u8]] = &[&rl, rb, &rps, &bst, &tb, &sl, sb];
    let (p0, p1) = siphash24_128(k0, k1, &[hdr, tail]);
    siphash24_128(k0 ^ p0, k1 ^ p1, &[&[&vl, vb]])
}

const IDLE_BUCKET_MAX_TTL: Duration = Duration::from_secs(60);
const TOKEN_SCALE: u64 = 1_000_000_000;
const IDLE_BUCKET_MAX_TTL_NS: u64 = 60_000_000_000;
const SHARDS: usize = 256;

#[inline]
fn gossip_dirty_cap_per_shard() -> usize {
    static CAP: OnceLock<usize> = OnceLock::new();
    *CAP.get_or_init(|| {
        crate::runtime::env_parse_clamped("RGNIX_GOSSIP_DIRTY_CAP_PER_SHARD", 64usize, 16, 4096)
    })
}

#[inline(always)]
fn refill_tokens(tokens: u64, dt: Duration, rps: u32, bn: u64) -> u64 {
    let add = if dt.as_secs() == 0 {
        (u64::from(dt.subsec_nanos()) * u64::from(rps)).min(bn)
    } else {
        let prod = dt.as_nanos().saturating_mul(u128::from(rps));
        prod.min(u128::from(bn)) as u64
    };
    tokens.min(bn).saturating_add(add).min(bn)
}
#[inline]
fn rate_evict_at(now: Instant, tn: u64, rps: u32, burst: u32) -> Instant {
    let cap = u64::from(burst).saturating_mul(TOKEN_SCALE);
    let def = cap.saturating_sub(tn);
    if def == 0 {
        now
    } else if rps == 0 || def >= u64::from(rps).saturating_mul(IDLE_BUCKET_MAX_TTL_NS) {
        now + IDLE_BUCKET_MAX_TTL
    } else {
        now + Duration::from_nanos(def.div_ceil(u64::from(rps)))
    }
}

#[derive(Default)]
struct TMeta {
    idle: BTreeSet<(Instant, u64, BucketKey)>,
    seq: u64,
    dirty: Vec<BucketKey>,
    ev: Vec<gossip::RateGossipDelta>,
}
impl TMeta {
    #[inline]
    fn next_seq(&mut self) -> u64 {
        let s = self.seq;
        self.seq = s.wrapping_add(1);
        s
    }
}
#[derive(Default)]
struct Table(BucketMap, TMeta);
impl Table {
    fn evict_expired(&mut self, now: Instant) -> usize {
        let (mut removed, Table(buckets, m)) = (0, self);
        while let Some(&(hint, seq, key)) = m.idle.first() {
            if hint > now {
                break;
            }
            m.idle.remove(&(hint, seq, key));
            if let Some(b) = buckets.get_mut(&key)
                && b.active == 0
                && b.seq == seq
            {
                if b.per_second > 0 {
                    b.evict_at = rate_evict_at(b.touched, b.tokens_nano, b.per_second, b.burst);
                }
                if b.evict_at <= now {
                    if let Some(rm) = buckets.remove(&key) {
                        if rm.gossip_pending > 0 && m.ev.len() < gossip_dirty_cap_per_shard() {
                            m.ev.push(gossip::mk(key, rm.gossip_pending, rm.per_second, rm.burst));
                        }
                        removed += 1;
                    }
                } else {
                    b.retrack_at = now + Duration::from_secs(1);
                    m.idle.insert((b.evict_at, seq, key));
                }
            }
        }
        removed
    }
}

#[repr(align(128))]
#[derive(Default)]
struct Shard(Mutex<Table>, AtomicBool);
#[inline(always)]
fn shard_idx(key: BucketKey) -> usize {
    (key.0 as usize) & (SHARDS - 1)
}
#[inline(always)]
fn lock_shard(s: &Shard) -> MutexGuard<'_, Table> {
    s.0.lock().unwrap_or_else(|e| e.into_inner())
}

pub struct Limiter {
    capacity: AtomicUsize,
    total: AtomicUsize,
    gossip_k0: AtomicU64,
    gossip_k1: AtomicU64,
    shards: Box<[Shard]>,
}
struct Bucket {
    tokens_nano: u64,
    active: u32,
    per_second: u32,
    burst: u32,
    gossip_pending: u32,
    touched: Instant,
    retrack_at: Instant,
    evict_at: Instant,
    seq: u64,
}
impl Bucket {
    fn new(tn: u64, rps: u32, burst: u32, now: Instant, ev: Instant, seq: u64) -> Self {
        Self {
            tokens_nano: tn,
            active: 0,
            per_second: rps,
            burst,
            gossip_pending: 0,
            touched: now,
            retrack_at: now + Duration::from_secs(1),
            evict_at: ev,
            seq,
        }
    }
}
pub struct Permit {
    limiter: Arc<Limiter>,
    key: BucketKey,
}
impl Drop for Permit {
    fn drop(&mut self) {
        let mut t = lock_shard(&self.limiter.shards[shard_idx(self.key)]);
        let (now, Table(buckets, m)) = (Instant::now(), &mut *t);
        if let Some(b) = buckets.get_mut(&self.key) {
            (b.active, b.touched) = (b.active.saturating_sub(1), now);
            if b.active == 0 {
                let seq = m.next_seq();
                (b.evict_at, b.retrack_at, b.seq) = (now, now + Duration::from_secs(1), seq);
                m.idle.insert((now, seq, self.key));
            }
        }
    }
}
impl Default for Limiter {
    fn default() -> Self {
        Self {
            capacity: 16384.into(),
            total: 0.into(),
            gossip_k0: DEFAULT_GOSSIP_K0.into(),
            gossip_k1: DEFAULT_GOSSIP_K1.into(),
            shards: (0..SHARDS).map(|_| Shard::default()).collect(),
        }
    }
}
struct Reservation<'a>(&'a AtomicUsize, usize);
impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        (self.1 > 0).then(|| self.0.fetch_sub(self.1, AcqRel));
    }
}

type SGuard<'a> = (MutexGuard<'a, Table>, &'a AtomicBool);
enum ShardLock<'a> {
    One(SGuard<'a>),
    Two(usize, SGuard<'a>, SGuard<'a>),
}
impl<'a> ShardLock<'a> {
    fn lock(shards: &'a [Shard], a: Option<BucketKey>, b: Option<BucketKey>) -> Self {
        let g = |i: usize| (lock_shard(&shards[i]), &shards[i].1);
        match (a.map(shard_idx), b.map(shard_idx)) {
            (Some(i), Some(j)) if i != j => {
                let (lo, hi) = if i < j { (i, j) } else { (j, i) };
                Self::Two(lo, g(lo), g(hi))
            }
            (Some(i), _) | (None, Some(i)) => Self::One(g(i)),
            (None, None) => unreachable!(),
        }
    }
    #[inline]
    fn contains(&self, key: BucketKey) -> bool {
        let g = match self {
            Self::One((g, _)) => g,
            Self::Two(lo, a, b) => {
                if shard_idx(key) == *lo {
                    &a.0
                } else {
                    &b.0
                }
            }
        };
        g.0.contains_key(&key)
    }
    #[inline]
    fn table_and_flag(&mut self, key: BucketKey) -> (&mut Table, &'a AtomicBool) {
        match self {
            Self::One((g, f)) => (g, *f),
            Self::Two(lo, a, b) => {
                let s = if shard_idx(key) == *lo { a } else { b };
                (&mut s.0, s.1)
            }
        }
    }
    fn evict_locked(&mut self, now: Instant) -> usize {
        match self {
            Self::One((g, _)) => g.evict_expired(now),
            Self::Two(_, a, b) => a.0.evict_expired(now) + b.0.evict_expired(now),
        }
    }
}

#[cold]
#[inline(never)]
fn retrack_idle(
    b: &mut Bucket,
    id: BucketKey,
    r: &Rate,
    now: Instant,
    old: Option<(Instant, u64)>,
    m: &mut TMeta,
) {
    b.evict_at = rate_evict_at(now, b.tokens_nano, r.per_second, r.burst);
    old.map(|(pa, ps)| m.idle.remove(&(pa, ps, id)));
    let seq = m.next_seq();
    m.idle.insert((b.evict_at, seq, id));
    (b.retrack_at, b.seq) = (now + Duration::from_secs(1), seq);
}
#[inline(always)]
#[allow(clippy::too_many_arguments)]
fn consume_rate(
    b: &mut Bucket,
    id: BucketKey,
    r: &Rate,
    now: Instant,
    existed: bool,
    old: Option<(Instant, u64)>,
    m: &mut TMeta,
    has_gossip: &AtomicBool,
) -> std::result::Result<(), u16> {
    let bn = u64::from(r.burst).saturating_mul(TOKEN_SCALE);
    (b.per_second, b.burst) = (r.per_second, r.burst);
    let now = now.max(b.touched);
    let dt = now.duration_since(b.touched);
    b.tokens_nano = refill_tokens(b.tokens_nano, dt, r.per_second, bn);
    let due = b.active == 0 && (!existed || now >= b.retrack_at);
    if b.tokens_nano < TOKEN_SCALE {
        b.touched = now;
        (!existed || due).then(|| retrack_idle(b, id, r, now, old, m));
        return Err(429);
    }
    (b.tokens_nano, b.touched) = (b.tokens_nano - TOKEN_SCALE, now);
    due.then(|| retrack_idle(b, id, r, now, old, m));
    if r.scope == RateScope::Gossip {
        if b.gossip_pending > 0 {
            b.gossip_pending = b.gossip_pending.saturating_add(1);
        } else if m.dirty.len() < gossip_dirty_cap_per_shard() {
            m.dirty.push(id);
            b.gossip_pending = 1;
            has_gossip.store(true, Release);
        }
    }
    Ok(())
}

impl Limiter {
    pub(crate) fn observation(&self) -> (usize, usize) {
        (self.total.load(Acquire), self.capacity.load(Relaxed))
    }
    pub fn set_capacity(&self, value: usize) {
        self.capacity.store(value, Relaxed);
    }
    /// Installs a cluster-derived 128-bit SipHash key for `scope=gossip` bucket IDs.
    pub fn set_gossip_key(&self, key: [u8; 16]) {
        let k0 = u64::from_le_bytes(key[..8].try_into().unwrap());
        let k1 = u64::from_le_bytes(key[8..16].try_into().unwrap());
        self.gossip_k1.store(k1, Relaxed);
        self.gossip_k0.store(k0, Release);
    }
    #[inline]
    pub(crate) fn gossip_bucket_key_scoped(
        &self,
        ns: Option<&str>,
        route: &str,
        rate: &Rate,
        val: &str,
    ) -> BucketKey {
        let (k0, k1) = (self.gossip_k0.load(Acquire), self.gossip_k1.load(Relaxed));
        hash_gossip_bucket_key_scoped(k0, k1, ns, route, rate, val)
    }
    fn try_reserve_slots(&self, needed: usize, cap: usize) -> bool {
        let f = |c: usize| (c.saturating_add(needed) <= cap).then_some(c + needed);
        needed == 0 || self.total.try_update(AcqRel, Acquire, f).is_ok()
    }
    #[inline]
    pub fn acquire(
        self: &Arc<Self>,
        route: &str,
        policy: &Policy,
        req: &RequestData,
        claims: &Claims,
    ) -> LimRes {
        self.acquire_scoped(None, route, policy, req, claims)
    }
    #[inline]
    pub fn acquire_scoped(
        self: &Arc<Self>,
        ns: Option<&str>,
        route: &str,
        policy: &Policy,
        req: &RequestData,
        claims: &Claims,
    ) -> LimRes {
        if policy.rate.is_none() && policy.concurrency.is_none() {
            return Ok(None);
        }
        let rate_id = policy.rate.as_ref().map(|r| {
            let v = r.key.value_ref(req, claims);
            if r.scope == RateScope::Gossip {
                self.gossip_bucket_key_scoped(ns, route, r, &v)
            } else {
                hash_bucket_key(route, 2, policy, &v)
            }
        });
        if policy.concurrency.is_none()
            && let (Some(r), Some(id)) = (&policy.rate, rate_id)
        {
            let (now, shard) = (Instant::now(), &self.shards[shard_idx(id)]);
            let mut t = lock_shard(shard);
            let Table(buckets, m) = &mut *t;
            if let Some(b) = buckets.get_mut(&id) {
                let old = (b.active == 0).then_some((b.evict_at, b.seq));
                consume_rate(b, id, r, now, true, old, m, &shard.1)?;
                return Ok(None);
            }
        }
        self.acquire_slow(route, policy, req, claims, rate_id)
    }
    #[cold]
    #[inline(never)]
    fn acquire_slow(
        self: &Arc<Self>,
        route: &str,
        policy: &Policy,
        req: &RequestData,
        claims: &Claims,
        rate_id: Option<BucketKey>,
    ) -> LimRes {
        let cap = self.capacity.load(Relaxed);
        let conc_id = policy
            .concurrency
            .as_ref()
            .map(|c| hash_bucket_key(route, 1, policy, &c.key.value_ref(req, claims)));
        let mut now = Instant::now();
        let mut g = ShardLock::lock(&self.shards, conc_id, rate_id);
        let need = |g: &ShardLock<'_>| {
            usize::from(conc_id.is_some_and(|i| !g.contains(i)))
                + usize::from(rate_id.is_some_and(|i| Some(i) != conc_id && !g.contains(i)))
        };
        let max_n =
            usize::from(conc_id.is_some()) + usize::from(rate_id.is_some() && rate_id != conc_id);
        let mut needed = need(&g);
        if needed > 0 && !self.try_reserve_slots(needed, cap) {
            let freed = g.evict_locked(now);
            if freed > 0 {
                self.total.fetch_sub(freed, AcqRel);
                needed = need(&g);
            }
            if !self.try_reserve_slots(needed, cap) {
                drop(g);
                for s in &self.shards {
                    let rm = lock_shard(s).evict_expired(now);
                    if rm > 0 && self.total.fetch_sub(rm, AcqRel) - rm + max_n <= cap {
                        break;
                    }
                }
                g = ShardLock::lock(&self.shards, conc_id, rate_id);
                now = Instant::now();
                needed = need(&g);
                if needed > 0 && !self.try_reserve_slots(needed, cap) {
                    return Err(503);
                }
            }
        }
        let mut res = Reservation(&self.total, needed);
        if let (Some(c), Some(id)) = (&policy.concurrency, conc_id) {
            let t = &g.table_and_flag(id).0.0;
            if t.get(&id).is_some_and(|b| b.active >= c.limit) {
                return Err(503);
            }
        }
        if let (Some(r), Some(id)) = (&policy.rate, rate_id) {
            let bn = u64::from(r.burst).saturating_mul(TOKEN_SCALE);
            let (Table(buckets, m), flag) = g.table_and_flag(id);
            let (b, ex, old) = match buckets.entry(id) {
                Entry::Occupied(e) => {
                    let b = e.into_mut();
                    let old = (b.active == 0).then_some((b.evict_at, b.seq));
                    (b, true, old)
                }
                Entry::Vacant(e) => {
                    res.1 -= 1;
                    let nb = Bucket::new(bn, r.per_second, r.burst, now, now, 0);
                    (e.insert(nb), false, None)
                }
            };
            consume_rate(b, id, r, now, ex, old, m, flag)?;
        }
        Ok(conc_id.map(|key| {
            let Table(buckets, m) = g.table_and_flag(key).0;
            let b = match buckets.entry(key) {
                Entry::Occupied(e) => {
                    let b = e.into_mut();
                    (b.active == 0).then(|| m.idle.remove(&(b.evict_at, b.seq, key)));
                    b
                }
                Entry::Vacant(e) => {
                    res.1 -= 1;
                    e.insert(Bucket::new(0, 0, 0, now, now, 0))
                }
            };
            (b.active, b.touched) = (b.active + 1, now.max(b.touched));
            Permit {
                limiter: self.clone(),
                key,
            }
        }))
    }
    /// Drains accumulated local hits for `scope=gossip` buckets into bounded UDP gossip batches.
    pub fn drain_gossip_batches(&self) -> Vec<Vec<gossip::RateGossipDelta>> {
        let mut all = Vec::new();
        let mut push = |key, mut h: u32, per_second, burst| {
            while h > 0 {
                let hits = h.min(gossip::MAX_RATE_VALUE);
                all.push(gossip::mk(key, hits, per_second, burst));
                h -= hits;
            }
        };
        for shard in &self.shards {
            if !shard.1.load(Acquire) {
                continue;
            }
            let mut t = lock_shard(shard);
            shard.1.store(false, Release);
            let Table(buckets, m) = &mut *t;
            for d in m.ev.drain(..) {
                push(d.key, d.hits, d.per_second, d.burst);
            }
            for k in m.dirty.drain(..) {
                if let Some(b) = buckets.get_mut(&k).filter(|b| b.gossip_pending > 0) {
                    let h = std::mem::take(&mut b.gossip_pending);
                    push(k, h, b.per_second, b.burst);
                }
            }
        }
        all.chunks(gossip::MAX_ENTRIES_PER_PACKET)
            .map(<[_]>::to_vec)
            .collect()
    }

    /// Applies remote peer token consumption received via authenticated `RGL1` gossip packets.
    pub fn apply_remote_hits(&self, key: BucketKey, hits: u32, per_second: u32, burst: u32) {
        if hits == 0 || per_second == 0 || burst == 0 {
            return;
        }
        let max = gossip::MAX_RATE_VALUE;
        let (rrps, rbst) = (per_second.min(max), burst.min(max));
        let debit = u64::from(hits.min(max)).saturating_mul(TOKEN_SCALE);
        let (cap, now) = (self.capacity.load(Relaxed), Instant::now());
        let mut table = lock_shard(&self.shards[shard_idx(key)]);
        let mut res = Reservation(&self.total, 0);
        if !table.0.contains_key(&key) {
            if !self.try_reserve_slots(1, cap) {
                let rm = table.evict_expired(now);
                (rm > 0).then(|| self.total.fetch_sub(rm, AcqRel));
                if !self.try_reserve_slots(1, cap) {
                    return;
                }
            }
            res.1 = 1;
        }
        let Table(buckets, m) = &mut *table;
        let seq = m.next_seq();
        match buckets.entry(key) {
            Entry::Occupied(e) => {
                let b = e.into_mut();
                if b.active > 0 || b.per_second == 0 || b.burst == 0 {
                    return;
                }
                m.idle.remove(&(b.evict_at, b.seq, key));
                let (rps, bst) = (b.per_second, b.burst);
                let bn = u64::from(bst).saturating_mul(TOKEN_SCALE);
                let t = now.max(b.touched);
                let dt = t.duration_since(b.touched);
                b.tokens_nano = refill_tokens(b.tokens_nano, dt, rps, bn).saturating_sub(debit);
                b.touched = t;
                b.evict_at = rate_evict_at(t, b.tokens_nano, rps, bst);
                (b.retrack_at, b.seq) = (t + Duration::from_secs(1), seq);
                m.idle.insert((b.evict_at, seq, key));
            }
            Entry::Vacant(e) => {
                res.1 -= 1;
                let tn = u64::from(rbst)
                    .saturating_mul(TOKEN_SCALE)
                    .saturating_sub(debit);
                let ev = rate_evict_at(now, tn, rrps, rbst);
                e.insert(Bucket::new(tn, rrps, rbst, now, ev, seq));
                m.idle.insert((ev, seq, key));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    impl Permit {
        pub(crate) fn bucket_key(&self) -> BucketKey {
            self.key
        }
    }
    impl Limiter {
        pub(crate) fn gossip_bucket_key(&self, route: &str, rate: &Rate, val: &str) -> BucketKey {
            self.gossip_bucket_key_scoped(None, route, rate, val)
        }
    }

    fn req_ip(ip: impl Into<String>) -> RequestData {
        RequestData {
            remote_addr: ip.into(),
            ..Default::default()
        }
    }

    #[test]
    fn evicts_full_refilled_rate_buckets_under_capacity_pressure_without_503() {
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(32);
        let policy = Policy {
            rate: Some(Rate {
                per_second: 200,
                burst: 10,
                key: Key::Ip,
                scope: RateScope::Local,
            }),
            concurrency: None,
            external_rate: None,
        };
        let claims = BTreeMap::new();
        // Saturate capacity with 32 distinct IPs (1 token consumed each -> refills to burst in 5ms).
        for i in 0..32 {
            assert!(
                limiter
                    .acquire("r1", &policy, &req_ip(format!("10.1.0.{i}")), &claims)
                    .is_ok()
            );
        }
        assert_eq!(limiter.observation(), (32, 32));

        // Wait 25ms (well below the 60s max idle TTL, long enough for 1 token to refill at 200 rps).
        std::thread::sleep(Duration::from_millis(25));

        // New unique clients must evict the full-refilled idle buckets instead of returning 503.
        for i in 32..64 {
            assert_eq!(
                limiter
                    .acquire("r1", &policy, &req_ip(format!("10.1.0.{i}")), &claims)
                    .err(),
                None,
                "new IP {i} should evict refilled bucket rather than failing closed with 503"
            );
        }
        assert!(limiter.observation().0 <= 32);
    }

    #[tokio::test]
    async fn gossip_scoped_rate_limit_converges_across_two_udp_replicas() {
        let sock_a = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock_b = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr_a = sock_a.local_addr().unwrap();
        let addr_b = sock_b.local_addr().unwrap();

        let master = [0x5au8; 32];
        let taint_secret = crate::defense::gossip::derive_gossip_key(&master);
        let rate_secret = gossip::derive_rate_limit_gossip_key(&master);

        let taint_a = Arc::new(crate::defense::taint::TaintTable::new(64));
        let taint_b = Arc::new(crate::defense::taint::TaintTable::new(64));
        let lim_a = Arc::new(Limiter::default());
        let lim_b = Arc::new(Limiter::default());
        let peers_a = Arc::new(crate::defense::gossip::GossipPeers::new(
            addr_b.port(),
            vec![addr_b],
            Some(addr_a),
        ));
        let peers_b = Arc::new(crate::defense::gossip::GossipPeers::new(
            addr_a.port(),
            vec![addr_a],
            Some(addr_b),
        ));
        let (_tx_a, rx_a) = tokio::sync::mpsc::channel(8);
        let (_tx_b, rx_b) = tokio::sync::mpsc::channel(8);
        let (shut_tx, shut_rx) = tokio::sync::watch::channel(false);

        let task_a = tokio::spawn(crate::defense::gossip::run_gossip_loop_with_rate_limiter(
            sock_a,
            taint_secret,
            rate_secret,
            101,
            taint_a,
            Some(lim_a.clone()),
            peers_a,
            rx_a,
            None,
            shut_rx.clone(),
        ));
        let task_b = tokio::spawn(crate::defense::gossip::run_gossip_loop_with_rate_limiter(
            sock_b,
            taint_secret,
            rate_secret,
            202,
            taint_b,
            Some(lim_b.clone()),
            peers_b,
            rx_b,
            None,
            shut_rx,
        ));

        let policy = Policy {
            rate: Some(Rate {
                per_second: 1,
                burst: 5,
                key: Key::Ip,
                scope: RateScope::Gossip,
            }),
            concurrency: None,
            external_rate: None,
        };
        let claims = BTreeMap::new();
        let req = req_ip("198.51.100.77");

        // Replica A consumes all 5 burst tokens for the client IP.
        for _ in 0..5 {
            assert!(lim_a.acquire("api-route", &policy, &req, &claims).is_ok());
        }
        assert_eq!(
            lim_a.acquire("api-route", &policy, &req, &claims).err(),
            Some(429)
        );

        // Wait for the 100ms gossip flush tick to propagate hits to Replica B.
        let mut rejected_on_b = false;
        for _ in 0..20 {
            tokio::time::sleep(Duration::from_millis(50)).await;
            if lim_b.acquire("api-route", &policy, &req, &claims).err() == Some(429) {
                rejected_on_b = true;
                break;
            }
        }
        assert!(
            rejected_on_b,
            "Replica B should reject the client IP with 429 after receiving RGL1 gossip deltas from Replica A"
        );

        let _ = shut_tx.send(true);
        let _ = task_a.await;
        let _ = task_b.await;
    }

    #[test]
    fn unrefilled_rate_limited_bucket_is_not_evicted_early_under_pressure() {
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(2);
        let slow_policy = Policy {
            rate: Some(Rate {
                per_second: 1,
                burst: 1,
                key: Key::Ip,
                scope: RateScope::Local,
            }),
            concurrency: None,
            external_rate: None,
        };
        let claims = BTreeMap::new();
        let abuser = req_ip("198.51.100.1");
        let peer2 = req_ip("198.51.100.2");
        let peer3 = req_ip("198.51.100.3");
        assert!(
            limiter
                .acquire("r1", &slow_policy, &abuser, &claims)
                .is_ok()
        );
        assert!(limiter.acquire("r1", &slow_policy, &peer2, &claims).is_ok());
        // Neither bucket has refilled (needs 1s), so capacity pressure returns 503 and preserves state.
        assert_eq!(
            limiter.acquire("r1", &slow_policy, &peer3, &claims).err(),
            Some(503)
        );
        assert_eq!(
            limiter.acquire("r1", &slow_policy, &abuser, &claims).err(),
            Some(429)
        );
    }

    #[test]
    fn idle_concurrency_buckets_evict_under_pressure_while_active_stay_pinned() {
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(2);
        let policy = Policy {
            rate: None,
            concurrency: Some(Concurrency {
                limit: 1,
                key: Key::Ip,
            }),
            external_rate: None,
        };
        let claims = BTreeMap::new();
        let p1 = limiter
            .acquire("r1", &policy, &req_ip("10.2.0.1"), &claims)
            .unwrap();
        let p2 = limiter
            .acquire("r1", &policy, &req_ip("10.2.0.2"), &claims)
            .unwrap();
        // Both active -> 3rd IP must fail 503.
        assert_eq!(
            limiter
                .acquire("r1", &policy, &req_ip("10.2.0.3"), &claims)
                .err(),
            Some(503)
        );
        // Drop p2 -> its idle concurrency bucket carries zero state and is immediately evictable.
        drop(p2);
        let p3 = limiter
            .acquire("r1", &policy, &req_ip("10.2.0.3"), &claims)
            .unwrap();
        // Active p1 must still enforce its concurrency limit of 1.
        assert_eq!(
            limiter
                .acquire("r1", &policy, &req_ip("10.2.0.1"), &claims)
                .err(),
            Some(503)
        );
        drop((p1, p3));
    }

    #[test]
    fn cross_shard_sweep_does_not_false_503_when_evicting_own_idle_concurrency_bucket() {
        // Regression for Z3 CE-PROXY-5: when `conc_id` exists (idle, expired) and `rate_id`
        // does not exist (`needed = 1`), evicting `conc_id` during the cross-shard sweep
        // raises post-sweep `needed` to 2; early-breaking at `total + 1 <= cap` previously
        // left other shards' expired buckets un-swept and returned false 503.
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(4);
        let policy = Policy {
            rate: Some(Rate {
                per_second: 1000,
                burst: 10,
                key: Key::Ip,
                scope: RateScope::Local,
            }),
            concurrency: Some(Concurrency {
                limit: 2,
                key: Key::Ip,
            }),
            external_rate: None,
        };
        let conc_only = policy.concurrency_only();
        let claims = BTreeMap::new();
        // Create 4 idle (immediately expired) concurrency buckets filling capacity = 4.
        let p0 = limiter
            .acquire("r1", &conc_only, &req_ip("10.9.0.1"), &claims)
            .unwrap();
        let p1 = limiter
            .acquire("r1", &conc_only, &req_ip("10.9.0.2"), &claims)
            .unwrap();
        let p2 = limiter
            .acquire("r1", &conc_only, &req_ip("10.9.0.3"), &claims)
            .unwrap();
        let p3 = limiter
            .acquire("r1", &conc_only, &req_ip("10.9.0.4"), &claims)
            .unwrap();
        drop((p0, p1, p2, p3));
        assert_eq!(limiter.observation(), (4, 4));
        // Now acquire BOTH conc+rate for 10.9.0.1 (whose conc_id already exists and is expired!).
        // Must sweep enough idle buckets across shards to fit both conc_id and rate_id (no 503).
        let permit = limiter
            .acquire("r1", &policy, &req_ip("10.9.0.1"), &claims)
            .expect("sweep must reclaim enough expired buckets for both conc and rate");
        assert!(limiter.observation().0 <= 4);
        drop(permit);
    }

    #[test]
    fn prop_rate_evict_at_monotonicity_and_zero_state_loss_and_capacity_conservation() {
        use crate::prop_tests::{Rng, Shrink, cases, forall};

        #[derive(Clone, Debug)]
        struct Step {
            dt_ms: u64,
            request: bool,
        }
        impl Shrink for Step {}

        #[derive(Clone, Debug)]
        struct RateTrace {
            per_second: u32,
            burst: u32,
            steps: Vec<Step>,
        }
        impl Shrink for RateTrace {
            fn shrink(&self) -> Vec<Self> {
                self.steps
                    .shrink()
                    .into_iter()
                    .map(|steps| Self {
                        steps,
                        ..self.clone()
                    })
                    .collect()
            }
        }

        // Formal state-machine check of exact token-bucket arithmetic & rate_evict_at invariants
        // under arbitrary bursts and virtual clock steps.
        forall(
            "traffic_rate_evict_monotonicity_and_conservation",
            cases(512),
            |rng: &mut Rng| {
                let per_second = rng.range_u64(1, 10_000) as u32;
                let burst = rng.range_u64(1, 500) as u32;
                let n = rng.range_usize(1, 40);
                let steps = (0..n)
                    .map(|_| Step {
                        dt_ms: if rng.chance(1, 3) {
                            0
                        } else {
                            rng.range_u64(1, 2500)
                        },
                        request: rng.chance(4, 5),
                    })
                    .collect();
                RateTrace {
                    per_second,
                    burst,
                    steps,
                }
            },
            |trace| {
                let origin = Instant::now();
                let burst_nano = u64::from(trace.burst).saturating_mul(TOKEN_SCALE);
                let mut now = origin;
                let mut tokens_nano = burst_nano;
                let mut touched = origin;
                let mut evict_at =
                    rate_evict_at(origin, tokens_nano, trace.per_second, trace.burst);
                let mut idle_evict_at = evict_at;
                let mut idle_touched = origin;

                for step in &trace.steps {
                    now += Duration::from_millis(step.dt_ms);
                    // Simulate lazy eviction check at `now`:
                    if idle_evict_at <= now {
                        if evict_at <= now {
                            // Verify exact zero semantic state loss: if not capped by 60s max TTL,
                            // bucket must be 100% full-refilled (exact integer equality).
                            let refill = now
                                .duration_since(touched)
                                .as_nanos()
                                .saturating_mul(u128::from(trace.per_second))
                                .min(u128::from(burst_nano))
                                as u64;
                            let refilled = tokens_nano.saturating_add(refill).min(burst_nano);
                            let capped_by_max_ttl =
                                now.duration_since(touched) >= IDLE_BUCKET_MAX_TTL;
                            if !capped_by_max_ttl && refilled != burst_nano {
                                return Err(format!(
                                    "early eviction lost token state: refilled={refilled} != burst_nano={burst_nano}"
                                ));
                            }
                            // Evicted bucket resets to full on next arrival.
                            tokens_nano = burst_nano;
                            touched = now;
                            evict_at = now;
                            idle_evict_at = now;
                            idle_touched = now;
                        } else {
                            idle_evict_at = evict_at;
                            idle_touched = now;
                        }
                    }
                    if step.request {
                        let refill =
                            now.duration_since(touched)
                                .as_nanos()
                                .saturating_mul(u128::from(trace.per_second))
                                .min(u128::from(burst_nano)) as u64;
                        let refilled = tokens_nano.saturating_add(refill).min(burst_nano);
                        if refilled > burst_nano {
                            return Err(format!(
                                "token conservation violated: {refilled} > {burst_nano}"
                            ));
                        }
                        let new_tokens = if refilled >= TOKEN_SCALE {
                            refilled - TOKEN_SCALE
                        } else {
                            refilled
                        };
                        let new_evict =
                            rate_evict_at(now, new_tokens, trace.per_second, trace.burst);
                        // Exact integer monotonicity: `new_evict >= idle_evict_at` with zero tolerance.
                        if new_evict < idle_evict_at {
                            return Err(format!(
                                "evict_at regressed below idle_evict_at: new={new_evict:?} < idle={idle_evict_at:?}"
                            ));
                        }
                        tokens_nano = new_tokens;
                        touched = now;
                        evict_at = new_evict;
                        if now.duration_since(idle_touched) >= Duration::from_secs(1) {
                            idle_evict_at = evict_at;
                            idle_touched = now;
                        }
                    }
                }
                Ok(())
            },
        );

        // Live Limiter capacity-bound & exact total==sum(shards) invariant across mixed
        // rate + concurrency acquire/drop sequences under tight capacity pressure.
        let limiter = Arc::new(Limiter::default());
        limiter.set_capacity(6);
        let policy = Policy {
            rate: Some(Rate {
                per_second: 1000,
                burst: 2,
                key: Key::Ip,
                scope: RateScope::Local,
            }),
            concurrency: Some(Concurrency {
                limit: 2,
                key: Key::Ip,
            }),
            external_rate: None,
        };
        let claims = BTreeMap::new();
        let mut rng = Rng::from_env(0x7472_6166);
        let mut permits = Vec::new();
        for _ in 0..200 {
            if !permits.is_empty() && rng.chance(1, 3) {
                let idx = rng.next_usize(permits.len());
                permits.swap_remove(idx);
            } else {
                let ip = format!("10.77.0.{}", rng.next_usize(12));
                if let Ok(Some(p)) = limiter.acquire("r", &policy, &req_ip(ip), &claims) {
                    permits.push(p);
                }
            }
            let (total, cap) = limiter.observation();
            assert!(total <= cap, "capacity violated: total={total} > cap={cap}");
            let shard_sum: usize = limiter
                .shards
                .iter()
                .map(|s| s.0.lock().unwrap().0.len())
                .sum();
            assert_eq!(
                total, shard_sum,
                "Limiter::total ({total}) drifted from exact shard bucket sum ({shard_sum})"
            );
        }
        drop(permits);
    }

    #[test]
    fn external_rate_limit_k8s_dns_enforces_strict_service_grammar_and_namespace_isolation() {
        let mk = |ep: &str| ExternalRateLimit {
            endpoint: ep.into(),
            domain: "api".into(),
            timeout: Duration::from_millis(50),
            failure: FailureMode::Closed,
            key: Key::Ip,
            descriptor_key: "client_ip".into(),
            headers_passthrough: false,
            ca_pem: None,
        };
        for ok in [
            "http://rls.app:8081",
            "http://rls.app.svc:8081",
            "http://rls.app.svc.cluster.local:8081",
            "https://rls.app.svc.cluster.local.:8443",
        ] {
            mk(ok)
                .validate_kubernetes_namespace("app")
                .unwrap_or_else(|e| panic!("expected valid K8s Service DNS {ok}: {e:#}"));
        }
        for bad in [
            "http://evil.app.svc.attacker.com:8081",
            "https://attacker.example.com:443",
            "http://rls.app.pod.cluster.local:8081",
            "http://metadata.goog:80",
            "http://metadata.google.internal:80",
            "http://foo.localhost:8081",
            "http://localhost.app:8081",
            "http://169.254.169.254:80",
            "http://svc.kube-system.svc:8081",
            "http://svc.kube-system:8081",
            "http://kubernetes.default:443",
            "http://kubernetes.default.svc:443",
            "http://kubernetes.default.svc.cluster.local:443",
            "http://rls.app.svc.other.local:8081",
        ] {
            assert!(
                mk(bad).validate_kubernetes().is_err(),
                "expected forbidden/invalid K8s endpoint: {bad}"
            );
            assert!(
                mk(bad).validate_kubernetes_namespace("app").is_err(),
                "expected forbidden/invalid namespaced K8s endpoint: {bad}"
            );
        }
        let cross = mk("http://rls.platform.svc.cluster.local:8081");
        assert!(cross.validate_kubernetes_namespace("app").is_err());
        assert!(
            cross
                .validate_kubernetes_with_grant("app", |_, _| false)
                .is_err()
        );
        cross
            .validate_kubernetes_with_grant("app", |ns, svc| ns == "platform" && svc == "rls")
            .unwrap();
    }

    #[test]
    fn k8s_service_dns_supports_custom_cluster_domain() {
        assert_eq!(
            ExternalRateLimit::parse_k8s_service_dns_with_domain(
                "rls.app.svc.corp.internal",
                "corp.internal"
            )
            .unwrap(),
            ("rls".to_owned(), "app".to_owned())
        );
        assert_eq!(
            ExternalRateLimit::parse_k8s_service_dns_with_domain("rls.app.svc", "corp.internal")
                .unwrap(),
            ("rls".to_owned(), "app".to_owned())
        );
        assert!(
            ExternalRateLimit::parse_k8s_service_dns_with_domain(
                "rls.app.svc.cluster.local",
                "corp.internal"
            )
            .is_err()
        );
        assert!(
            ExternalRateLimit::parse_k8s_service_dns_with_domain(
                "svc.kube-system.svc.corp.internal",
                "corp.internal"
            )
            .is_err()
        );
    }
}
