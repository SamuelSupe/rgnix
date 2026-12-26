use std::collections::BTreeMap;

/// Parses the first matching `name=value` cookie from a single `Cookie` header value,
/// trimming optional whitespace around `;` and `=`.
#[inline]
pub(crate) fn find_cookie_in_header<'a>(header: &'a str, name: &str) -> Option<&'a str> {
    header
        .split(';')
        .filter_map(|p| p.trim().split_once('='))
        .find(|(k, _)| k.trim_end() == name)
        .map(|(_, v)| v.trim_start())
}

/// An immutable HTTP header view until authentication needs to change it.
/// Standalone requests retain the last valid UTF-8 value for repeated fields,
/// matching their existing map projection. Gateway inputs retain first-value
/// lookup semantics while preserving the full raw HeaderMap for compression
/// and RFC 9113 multi-header Cookie lookups.
#[derive(Clone, Debug, Default)]
pub struct RequestHeaders {
    source: Option<http::HeaderMap>,
    values: BTreeMap<String, String>,
    first_value: bool,
    has_non_utf8: bool,
}

impl RequestHeaders {
    pub fn from_http(headers: &http::HeaderMap) -> Self {
        // Fast single-pass linear scan: avoids N hash lookups when all values are valid UTF-8.
        let has_non_utf8 = headers.iter().any(|(_, v)| v.to_str().is_err());
        let mut values = BTreeMap::new();
        if has_non_utf8 {
            // Populate lossy fallbacks ONLY when a header is present but has NO valid UTF-8
            // value (only `obs-text` bytes) so security scripts never see `nil` for a present
            // header while preserving last-valid-UTF-8 semantics when valid values exist.
            for name in headers.keys() {
                let mut last_raw = None;
                let mut has_utf8 = false;
                for v in headers.get_all(name) {
                    last_raw = Some(v);
                    if v.to_str().is_ok() {
                        has_utf8 = true;
                    }
                }
                if !has_utf8 && let Some(v) = last_raw {
                    values.insert(
                        name.as_str().into(),
                        String::from_utf8_lossy(v.as_bytes()).into_owned(),
                    );
                }
            }
        }
        Self {
            source: Some(headers.clone()),
            values,
            first_value: false,
            has_non_utf8,
        }
    }

    pub(crate) fn from_gateway(headers: &http::HeaderMap) -> Self {
        // Single-pass scan avoids N hash lookups and eager BTreeMap/String allocations for
        // standard UTF-8 headers; only materialize lossy fallbacks for rare non-UTF-8 values.
        let has_non_utf8 = headers.iter().any(|(_, v)| v.to_str().is_err());
        let mut values = BTreeMap::new();
        if has_non_utf8 {
            for name in headers.keys() {
                if let Some(v) = headers.get(name)
                    && v.to_str().is_err()
                {
                    values.insert(
                        name.as_str().into(),
                        String::from_utf8_lossy(v.as_bytes()).into_owned(),
                    );
                }
            }
        }
        Self {
            source: Some(headers.clone()),
            values,
            first_value: true,
            has_non_utf8,
        }
    }

    pub(crate) fn from_selected(headers: &http::HeaderMap, names: &[http::HeaderName]) -> Self {
        let mut selected = http::HeaderMap::new();
        let mut values = BTreeMap::new();
        let mut has_non_utf8 = false;
        for name in names {
            let mut last_raw = None;
            let mut has_utf8 = false;
            for value in headers.get_all(name) {
                selected.append(name.clone(), value.clone());
                last_raw = Some(value);
                if value.to_str().is_ok() {
                    has_utf8 = true;
                } else {
                    has_non_utf8 = true;
                }
            }
            if !has_utf8 && let Some(v) = last_raw {
                values.insert(
                    name.as_str().into(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                );
            }
        }
        Self {
            source: Some(selected),
            values,
            first_value: false,
            has_non_utf8,
        }
    }

    pub(crate) fn http_headers(&self) -> std::borrow::Cow<'_, http::HeaderMap> {
        if let Some(headers) = &self.source {
            return std::borrow::Cow::Borrowed(headers);
        }
        let map: http::HeaderMap = self
            .values
            .iter()
            .filter_map(|(k, v)| {
                Some((
                    k.parse::<http::HeaderName>().ok()?,
                    v.parse::<http::HeaderValue>().ok()?,
                ))
            })
            .collect();
        std::borrow::Cow::Owned(map)
    }

    #[inline]
    pub fn is_first_value(&self) -> bool {
        self.first_value
    }

    #[inline]
    pub fn count_raw_all(&self, name: &str) -> usize {
        match &self.source {
            Some(headers) => headers.get_all(name).iter().count(),
            None => usize::from(self.values.contains_key(name)),
        }
    }

    #[inline]
    pub fn has_non_utf8(&self, name: &str) -> bool {
        match &self.source {
            Some(headers) => headers.get_all(name).iter().any(|v| v.to_str().is_err()),
            None => false,
        }
    }

    #[inline]
    pub fn has_any_non_utf8(&self) -> bool {
        self.has_non_utf8
    }

    #[inline]
    pub fn cookie(&self, name: &str) -> Option<&str> {
        let mut found = None;
        let _ = self.any_cookie(name, |val| {
            found = Some(val);
            true
        });
        found
    }

    /// Evaluates `pred` across ALL values of cookie `name` across every `Cookie` header
    /// (prevents duplicate-cookie shadowing bypasses such as `Cookie: c=junk; c=cnry_REAL`).
    #[inline]
    pub fn any_cookie<'a>(&'a self, name: &str, mut pred: impl FnMut(&'a str) -> bool) -> bool {
        let needle = name.as_bytes();
        if let Some(headers) = &self.source {
            for h in headers.get_all("cookie") {
                for part in h.as_bytes().split(|&b| b == b';') {
                    let trimmed = part.trim_ascii();
                    if let Some(eq) = trimmed.iter().position(|&b| b == b'=')
                        && trimmed[..eq].trim_ascii_end() == needle
                        && let Ok(val) = std::str::from_utf8(trimmed[eq + 1..].trim_ascii_start())
                        && pred(val)
                    {
                        return true;
                    }
                }
            }
            return false;
        }
        self.values.get("cookie").is_some_and(|h| {
            h.split(';')
                .filter_map(|p| p.trim().split_once('='))
                .any(|(k, v)| k.trim_end() == name && pred(v.trim_start()))
        })
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        if let Some(val) = self.values.get(name) {
            return Some(val.as_str());
        }
        match &self.source {
            Some(headers) if self.first_value => headers.get(name).and_then(|v| v.to_str().ok()),
            Some(headers) => headers
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .next_back(),
            None => None,
        }
    }

    pub fn contains_key(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    pub fn from_multi(values: BTreeMap<String, Vec<String>>) -> Self {
        let mut map = http::HeaderMap::new();
        for (name, entries) in values {
            let Ok(hname) = http::header::HeaderName::from_bytes(name.as_bytes()) else {
                continue;
            };
            for val in entries {
                if let Ok(hval) = http::HeaderValue::from_str(&val) {
                    map.append(hname.clone(), hval);
                }
            }
        }
        Self {
            source: Some(map),
            values: BTreeMap::new(),
            first_value: false,
            has_non_utf8: false,
        }
    }

    #[inline]
    pub fn count_all(&self, name: &str) -> usize {
        match &self.source {
            Some(headers) => headers
                .get_all(name)
                .iter()
                .filter(|v| v.to_str().is_ok())
                .count(),
            None => usize::from(self.values.contains_key(name)),
        }
    }

    #[inline]
    pub fn nth_raw_bytes(&self, name: &str, idx: usize) -> Option<&[u8]> {
        match &self.source {
            Some(headers) => headers
                .get_all(name)
                .iter()
                .nth(idx)
                .map(http::HeaderValue::as_bytes),
            None => (idx == 0)
                .then(|| self.values.get(name).map(String::as_bytes))
                .flatten(),
        }
    }

    #[inline]
    pub fn nth_all(&self, name: &str, idx: usize) -> Option<&str> {
        match &self.source {
            Some(headers) => headers
                .get_all(name)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .nth(idx),
            None => (idx == 0)
                .then(|| self.values.get(name).map(String::as_str))
                .flatten(),
        }
    }

    #[inline]
    pub fn iter_all<'a>(&'a self, name: &str) -> impl Iterator<Item = &'a str> {
        let from_source = self
            .source
            .as_ref()
            .map(|headers| headers.get_all(name).iter().filter_map(|v| v.to_str().ok()));
        let from_values = if self.source.is_none() {
            self.values.get(name).map(String::as_str)
        } else {
            None
        };
        from_source.into_iter().flatten().chain(from_values)
    }

    #[inline(always)]
    pub fn visit_all<'a>(&'a self, mut f: impl FnMut(&'a str, &'a str)) {
        if let Some(headers) = &self.source {
            for (k, v) in headers.iter() {
                if let Ok(s) = v.to_str() {
                    f(k.as_str(), s);
                }
            }
            if self.values.is_empty() {
                return;
            }
        }
        for (k, v) in &self.values {
            f(k.as_str(), v.as_str());
        }
    }

    /// Visits every header value without dropping non-UTF-8 `obs-text` entries (even when
    /// another header with the same name is valid UTF-8), avoiding duplicate-header WAF bypasses.
    #[inline]
    pub fn visit_all_lossy<'a>(&'a self, mut f: impl FnMut(&'a str, std::borrow::Cow<'a, str>)) {
        if let Some(headers) = &self.source {
            for (k, v) in headers.iter() {
                match v.to_str() {
                    Ok(s) => f(k.as_str(), std::borrow::Cow::Borrowed(s)),
                    Err(_) => f(k.as_str(), String::from_utf8_lossy(v.as_bytes())),
                }
            }
            return;
        }
        for (k, v) in &self.values {
            f(k.as_str(), std::borrow::Cow::Borrowed(v.as_str()));
        }
    }

    pub fn get_all<'a>(&'a self, name: &str) -> Vec<&'a str> {
        self.iter_all(name).collect()
    }

    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        let use_values = self.source.is_none();
        self.values
            .iter()
            .take(if use_values { usize::MAX } else { 0 })
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .chain(
                self.source
                    .iter()
                    .take(if use_values { 0 } else { usize::MAX })
                    .flat_map(|headers| {
                        headers
                            .keys()
                            .filter_map(|name| self.get(name.as_str()).map(|v| (name.as_str(), v)))
                    }),
            )
    }

    pub fn to_map(&self) -> BTreeMap<String, String> {
        self.iter()
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect()
    }

    pub fn host_bytes(&self) -> usize {
        // The HTTP view also retains duplicates and non-UTF-8 values that RGL
        // cannot read. Charge those bytes to the host budget as well.
        match &self.source {
            Some(headers) => headers
                .iter()
                .map(|(k, v)| k.as_str().len() + v.len() + 64)
                .sum(),
            None => self
                .values
                .iter()
                .map(|(k, v)| k.len() + v.len() + 64)
                .sum(),
        }
    }

    fn materialize(&mut self) {
        if self.source.is_some() {
            self.values = self.to_map();
            self.source = None;
            self.first_value = false;
            self.has_non_utf8 = false;
        }
    }

    pub fn insert(&mut self, name: String, value: String) {
        if let Some(headers) = &mut self.source {
            if let (Ok(hname), Ok(hval)) = (
                http::header::HeaderName::from_bytes(name.as_bytes()),
                http::HeaderValue::from_str(&value),
            ) {
                self.values.remove(hname.as_str());
                headers.insert(hname, hval);
                return;
            }
            self.materialize();
        }
        self.values.insert(name, value);
    }

    pub fn remove(&mut self, name: &str) {
        if let Some(headers) = &mut self.source {
            headers.remove(name);
            if name.bytes().any(|b| b.is_ascii_uppercase()) {
                self.values.remove(&name.to_ascii_lowercase());
            } else {
                self.values.remove(name);
            }
            return;
        }
        self.values.remove(name);
    }
}

impl FromIterator<(String, String)> for RequestHeaders {
    fn from_iter<T: IntoIterator<Item = (String, String)>>(iter: T) -> Self {
        Self {
            source: None,
            values: iter.into_iter().collect(),
            first_value: false,
            has_non_utf8: false,
        }
    }
}

impl From<BTreeMap<String, String>> for RequestHeaders {
    fn from(values: BTreeMap<String, String>) -> Self {
        Self {
            source: None,
            values,
            first_value: false,
            has_non_utf8: false,
        }
    }
}

impl Extend<(String, String)> for RequestHeaders {
    fn extend<T: IntoIterator<Item = (String, String)>>(&mut self, iter: T) {
        self.materialize();
        self.values.extend(iter);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_single_pass_non_utf8_and_lossy_visit_cover_duplicates() {
        let mut hm = http::HeaderMap::new();
        hm.insert("x-clean", "ok".parse().unwrap());
        let clean = RequestHeaders::from_http(&hm);
        assert!(!clean.has_any_non_utf8());
        assert_eq!(clean.get("x-clean"), Some("ok"));

        hm.append(
            "user-agent",
            http::HeaderValue::from_bytes(b"sqlmap\xff").unwrap(),
        );
        hm.append("user-agent", "Mozilla/5.0".parse().unwrap());
        let mixed = RequestHeaders::from_http(&hm);
        assert!(mixed.has_any_non_utf8());
        // Standard `get` keeps last valid UTF-8, while `visit_all_lossy` exposes both values.
        assert_eq!(mixed.get("user-agent"), Some("Mozilla/5.0"));
        let mut seen = Vec::new();
        mixed.visit_all_lossy(|k, v| {
            if k == "user-agent" {
                seen.push(v.into_owned());
            }
        });
        assert_eq!(seen.len(), 2);
        assert!(seen[0].starts_with("sqlmap"));
        assert_eq!(seen[1], "Mozilla/5.0");

        // `any_cookie` and `cookie` both trim whitespace around `=`.
        let mut cm = http::HeaderMap::new();
        cm.insert(
            "cookie",
            "a=1; canary = \"tok123\"; sid = v1".parse().unwrap(),
        );
        let ch = RequestHeaders::from_http(&cm);
        assert!(ch.any_cookie("canary", |v| v.trim_matches('"') == "tok123"));
        assert_eq!(ch.cookie("sid"), Some("v1"));

        // Mixed-case insert/remove clears stale lowercase non-UTF-8 fallback in `self.values`.
        let mut raw = http::HeaderMap::new();
        raw.insert("x-bin", http::HeaderValue::from_bytes(b"bad\xff").unwrap());
        let mut rh = RequestHeaders::from_http(&raw);
        assert!(rh.get("x-bin").unwrap().starts_with("bad"));
        rh.insert("X-Bin".into(), "clean".into());
        assert_eq!(rh.get("x-bin"), Some("clean"));
        let mut rh2 = RequestHeaders::from_http(&raw);
        rh2.remove("X-Bin");
        assert_eq!(rh2.get("x-bin"), None);
    }
}
