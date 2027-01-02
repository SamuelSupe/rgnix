use anyhow::{Result, ensure};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};

#[derive(Clone, clap::Args)]
pub struct Forwarding {
    #[arg(long, value_delimiter = ',')]
    pub trusted_proxy: Vec<IpNet>,
    #[arg(long, default_value = "x-forwarded-for")]
    pub real_ip_header: String,
    #[arg(long)]
    pub real_ip_recursive: bool,
    #[arg(long)]
    pub proxy_protocol: bool,
}
impl Forwarding {
    pub fn policy(&self) -> Result<IdentityPolicy> {
        let policy = IdentityPolicy {
            trusted: self
                .trusted_proxy
                .iter()
                .copied()
                .map(canonical_net)
                .collect(),
            header: self.real_ip_header.to_ascii_lowercase(),
            recursive: self.real_ip_recursive,
            access: vec![],
        };
        policy.validate()?;
        ensure!(
            !self.proxy_protocol || !self.trusted_proxy.is_empty(),
            "PROXY protocol requires at least one --trusted-proxy CIDR"
        );
        Ok(policy)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct IdentityPolicy {
    pub trusted: Vec<IpNet>,
    pub header: String,
    pub recursive: bool,
    pub access: Vec<AccessRule>,
}

impl Default for IdentityPolicy {
    fn default() -> Self {
        Self {
            trusted: vec![],
            header: "x-real-ip".into(),
            recursive: false,
            access: vec![],
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct AccessRule {
    pub network: Option<IpNet>,
    pub allow: bool,
}

pub fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

pub fn canonical_net(net: IpNet) -> IpNet {
    match net {
        IpNet::V6(v6) if v6.prefix_len() >= 96 => {
            if let Some(v4) = v6.network().to_ipv4_mapped()
                && let Ok(v4_net) = ipnet::Ipv4Net::new(v4, v6.prefix_len() - 96)
            {
                return IpNet::V4(v4_net);
            }
            IpNet::V6(v6)
        }
        other => other,
    }
}

impl IdentityPolicy {
    pub fn trusts(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        self.trusted
            .iter()
            .any(|net| canonical_net(*net).contains(&ip))
    }
    pub fn allows(&self, ip: IpAddr) -> bool {
        let ip = canonical_ip(ip);
        self.access
            .iter()
            .find(|r| r.network.is_none_or(|net| canonical_net(net).contains(&ip)))
            .is_none_or(|r| r.allow)
    }
    pub fn validate(&self) -> Result<()> {
        let max_cidrs =
            crate::runtime::env_parse_clamped("RGNIX_IDENTITY_MAX_CIDRS", 256usize, 16, 65_536);
        ensure!(
            self.trusted.len() <= max_cidrs && self.access.len() <= max_cidrs,
            "too many trusted proxies or access rules (maximum {max_cidrs})"
        );
        http::header::HeaderName::from_bytes(self.header.as_bytes())?;
        Ok(())
    }

    /// Resolve the effective client IP walking trusted-proxy hops right-to-left.
    /// Untrusted leftmost entries supplied by external clients are never parsed,
    /// preventing attackers from forcing fallback to a trusted internal `peer` IP.
    /// Returns `Err(...)` only if a hop at the trusted boundary itself is malformed.
    pub fn resolve_checked(
        &self,
        peer: IpAddr,
        headers: &http::HeaderMap,
        proxy: Option<IpAddr>,
    ) -> std::result::Result<IpAddr, &'static str> {
        let peer = canonical_ip(peer);
        if !self.trusts(peer) {
            return Ok(peer);
        }
        if self.header == "proxy_protocol" {
            return Ok(proxy.map(canonical_ip).unwrap_or(peer));
        }
        // When an L4 PROXY-protocol forwarder passed the verified client address, advance
        // the effective peer to `proxy_ip` before evaluating L7 forwarding headers so an
        // external client cannot spoof X-Forwarded-For / X-Real-IP through an L4 LB.
        let peer = match proxy.map(canonical_ip) {
            Some(proxy_ip) => {
                if !self.trusts(proxy_ip) {
                    return Ok(proxy_ip);
                }
                proxy_ip
            }
            None => peer,
        };
        let values: Vec<&http::HeaderValue> = headers.get_all(&self.header).iter().collect();
        if values.is_empty() {
            return Ok(peer);
        }
        let mut selected = peer;
        let mut inspected_hops = 0usize;
        let mut inspected_bytes = 0usize;
        for value in values.into_iter().rev() {
            let raw = value.as_bytes();
            let elements: Vec<&[u8]> = if self.header == "forwarded" {
                split_quoted(raw, b',').map_err(|()| "malformed Forwarded header")?
            } else {
                raw.split(|&b| b == b',').collect()
            };
            for hop in elements.into_iter().rev() {
                inspected_bytes = inspected_bytes.saturating_add(hop.len());
                inspected_hops += 1;
                if inspected_bytes > 8192 || inspected_hops > 64 {
                    return Err("forwarding header exceeds limits");
                }
                let hop_str =
                    std::str::from_utf8(hop).map_err(|_| "non-UTF-8 forwarding header")?;
                let extracted = if self.header == "forwarded" {
                    parse_forwarded_for(hop_str)
                        .map_err(|()| "malformed Forwarded for parameter")?
                } else {
                    hop_str.trim().to_owned()
                };
                let stripped = extracted
                    .strip_prefix('"')
                    .and_then(|v| v.strip_suffix('"'))
                    .unwrap_or(&extracted);
                let address =
                    parse_address(stripped).ok_or("invalid client address in forwarding header")?;
                selected = address;
                if !self.recursive || !self.trusts(selected) {
                    return Ok(selected);
                }
            }
        }
        Ok(selected)
    }

    pub fn resolve(
        &self,
        peer: IpAddr,
        headers: &http::HeaderMap,
        proxy: Option<IpAddr>,
    ) -> IpAddr {
        self.resolve_checked(peer, headers, proxy)
            .unwrap_or_else(|_| canonical_ip(peer))
    }

    pub fn scheme<'a>(&self, peer: IpAddr, headers: &'a http::HeaderMap, tls: bool) -> &'a str {
        self.scheme_with_proxy(peer, headers, tls, None)
    }

    pub fn scheme_with_proxy<'a>(
        &self,
        peer: IpAddr,
        headers: &'a http::HeaderMap,
        tls: bool,
        proxy: Option<IpAddr>,
    ) -> &'a str {
        // An L4 PROXY-protocol forwarder does not sanitize client X-Forwarded-Proto headers;
        // never trust X-Forwarded-Proto when using proxy_protocol or when the PROXY-protocol
        // client IP itself is not a trusted L7 proxy.
        let trust_l7_proto = self.header != "proxy_protocol"
            && self.trusts(peer)
            && proxy.is_none_or(|p| self.trusts(p));
        if trust_l7_proto {
            if self.header == "forwarded"
                && let Some(proto) = self.resolve_forwarded_proto(headers)
            {
                return proto;
            }
            if let Some(proto) = self.resolve_xfp_proto(headers) {
                return proto;
            }
        }
        if tls { "https" } else { "http" }
    }

    fn resolve_forwarded_proto(&self, headers: &http::HeaderMap) -> Option<&'static str> {
        let values: Vec<&http::HeaderValue> = headers.get_all("forwarded").iter().collect();
        if values.is_empty() {
            return None;
        }
        let mut last_proto: Option<&'static str> = None;
        let mut inspected_hops = 0usize;
        let mut inspected_bytes = 0usize;
        for value in values.into_iter().rev() {
            let elements = split_quoted(value.as_bytes(), b',').ok()?;
            for hop in elements.into_iter().rev() {
                inspected_bytes = inspected_bytes.saturating_add(hop.len());
                inspected_hops += 1;
                if inspected_bytes > 8192 || inspected_hops > 64 {
                    return None;
                }
                let hop_str = std::str::from_utf8(hop).ok()?;
                if let Some(proto) = parse_forwarded_proto(hop_str) {
                    last_proto = Some(proto);
                }
                let addr = parse_forwarded_for(hop_str)
                    .ok()
                    .and_then(|s| parse_address(s.trim_matches('"')));
                if !self.recursive || !addr.is_some_and(|a| self.trusts(a)) {
                    return last_proto;
                }
            }
        }
        last_proto
    }

    fn resolve_xfp_proto(&self, headers: &http::HeaderMap) -> Option<&'static str> {
        let values: Vec<&http::HeaderValue> = headers.get_all("x-forwarded-proto").iter().collect();
        if values.is_empty() {
            return None;
        }
        let mut hops = Vec::new();
        for v in values {
            let s = v.to_str().ok()?;
            for part in s.split(',') {
                let p = part.trim();
                if p.is_empty() {
                    return None;
                }
                let norm = if p.eq_ignore_ascii_case("https") {
                    "https"
                } else if p.eq_ignore_ascii_case("http") {
                    "http"
                } else {
                    return None;
                };
                hops.push(norm);
                if hops.len() > 64 {
                    return None;
                }
            }
        }
        if hops.is_empty() {
            return None;
        }
        if !self.recursive || hops.len() == 1 {
            return hops.last().copied();
        }
        // Under recursive multi-hop forwarding, align hop depth with trusted XFF entries when
        // available; otherwise use the outermost trusted proxy's proto (first element if all
        // intermediate XFF hops are trusted, else rightmost untrusted boundary).
        let xff_addrs: Vec<IpAddr> = headers
            .get_all(self.header.as_str())
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|s| s.split(','))
            .filter_map(|h| parse_address(h.trim().trim_matches('"')))
            .collect();
        if xff_addrs.len() == hops.len() {
            for idx in (0..xff_addrs.len()).rev() {
                if !self.trusts(xff_addrs[idx]) {
                    return Some(hops[idx]);
                }
            }
            return hops.first().copied();
        }
        hops.last().copied()
    }
}

fn split_quoted(input: &[u8], delim: u8) -> std::result::Result<Vec<&[u8]>, ()> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_quotes = false;
    let mut escaped = false;
    for (i, &b) in input.iter().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if in_quotes {
            if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_quotes = false;
            }
        } else if b == b'"' {
            in_quotes = true;
        } else if b == delim {
            parts.push(&input[start..i]);
            start = i + 1;
        }
    }
    if in_quotes || escaped {
        return Err(());
    }
    parts.push(&input[start..]);
    Ok(parts)
}

fn parse_forwarded_for(hop: &str) -> std::result::Result<String, ()> {
    let mut found: Option<String> = None;
    for param in split_quoted(hop.as_bytes(), b';')? {
        let param = std::str::from_utf8(param).map_err(|_| ())?.trim();
        if param.is_empty() {
            continue;
        }
        let Some((k, v)) = param.split_once('=') else {
            return Err(());
        };
        if k.trim().eq_ignore_ascii_case("for") {
            if found.is_some() {
                return Err(());
            }
            let v = v.trim();
            if let Some(inner) = v.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                let mut unescaped = String::with_capacity(inner.len());
                let mut chars = inner.chars();
                while let Some(c) = chars.next() {
                    if c == '\\' {
                        unescaped.push(chars.next().ok_or(())?);
                    } else {
                        unescaped.push(c);
                    }
                }
                found = Some(unescaped);
            } else {
                found = Some(v.to_owned());
            }
        }
    }
    found.ok_or(())
}

fn parse_forwarded_proto(hop: &str) -> Option<&'static str> {
    let mut found: Option<&'static str> = None;
    for param in split_quoted(hop.as_bytes(), b';').ok()? {
        let param = std::str::from_utf8(param).ok()?.trim();
        if param.is_empty() {
            continue;
        }
        let (k, v) = param.split_once('=')?;
        if k.trim().eq_ignore_ascii_case("proto") {
            if found.is_some() {
                return None;
            }
            let raw = v.trim().trim_matches('"');
            let norm = if raw.eq_ignore_ascii_case("https") {
                "https"
            } else if raw.eq_ignore_ascii_case("http") {
                "http"
            } else {
                return None;
            };
            found = Some(norm);
        }
    }
    found
}

fn parse_address(value: &str) -> Option<IpAddr> {
    value
        .parse()
        .ok()
        .or_else(|| value.parse::<SocketAddr>().ok().map(|s| s.ip()))
        .or_else(|| value.strip_prefix('[')?.strip_suffix(']')?.parse().ok())
        .map(canonical_ip)
}

pub fn network(value: &str) -> Result<IpNet> {
    value
        .parse::<IpNet>()
        .map(canonical_net)
        .or_else(|_| value.parse::<IpAddr>().map(canonical_ip).map(IpNet::from))
        .map_err(Into::into)
}
