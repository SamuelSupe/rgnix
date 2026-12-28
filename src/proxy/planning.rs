use crate::{
    model::PathMatch,
    script::{Edits, RequestData},
};

#[cfg(test)]
pub(crate) fn outbound_uri(
    original: &str,
    request: &RequestData,
    edits: &Edits,
    matcher: &PathMatch,
    proxy_uri: Option<&str>,
) -> String {
    outbound_uri_with_encoded(original, request, edits, None, matcher, proxy_uri)
}

pub(crate) fn outbound_uri_with_encoded(
    original: &str,
    request: &RequestData,
    edits: &Edits,
    encoded_path: Option<&str>,
    matcher: &PathMatch,
    proxy_uri: Option<&str>,
) -> String {
    let path = if let Some(path) = &edits.path {
        super::encode_path(path)
    } else if let Some(encoded) = encoded_path {
        encoded.to_owned()
    } else if let Some(uri) = proxy_uri {
        let suffix = request
            .path
            .strip_prefix(matcher.path())
            .unwrap_or(&request.path);
        format!("{uri}{}", super::encode_path(suffix))
    } else if edits.query.is_some() {
        let raw_path = original.split_once('?').map_or(original, |(path, _)| path);
        super::canonicalize_raw_path(raw_path).into_owned()
    } else {
        super::canonicalize_raw_uri(original).into_owned()
    };
    if edits.path.is_some()
        || encoded_path.is_some()
        || edits.query.is_some()
        || proxy_uri.is_some()
    {
        let query = edits.query.as_deref().unwrap_or(&request.query);
        if !query.is_empty() && !path.contains('?') {
            return format!("{path}?{query}");
        }
    }
    path
}
pub(crate) struct Variables<'a> {
    pub request: &'a RequestData,
    pub edits: &'a Edits,
    pub original_uri: &'a str,
    pub original_peer: &'a str,
    pub scheme: &'a str,
    pub server_name: &'a str,
    pub tls_protocol: &'a str,
    pub tls_cipher: &'a str,
    pub tls_curve: &'a str,
}
impl Variables<'_> {
    pub fn expand(&self, input: &str, proxy_host: &str) -> String {
        let mut output = String::new();
        let mut rest = input;
        while let Some(i) = rest.find('$') {
            output.push_str(&rest[..i]);
            rest = &rest[i + 1..];
            let end = rest
                .find(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .unwrap_or(rest.len());
            let key = &rest[..end];
            let value: std::borrow::Cow<'_, str> = match key {
                "host" if self.request.host.is_empty() => self.server_name.into(),
                "host" => self.request.host.as_str().into(),
                "http_host" => self
                    .request
                    .headers
                    .get("host")
                    .map(std::borrow::Cow::Borrowed)
                    .unwrap_or_default(),
                "scheme" => {
                    if self.scheme.is_empty() {
                        "http".into()
                    } else {
                        self.scheme.into()
                    }
                }
                "request_uri" => self.original_uri.into(),
                "uri" => self
                    .edits
                    .path
                    .as_ref()
                    .unwrap_or(&self.request.path)
                    .as_str()
                    .into(),
                "args" => self
                    .edits
                    .query
                    .as_ref()
                    .unwrap_or(&self.request.query)
                    .as_str()
                    .into(),
                "request_method" => self.request.method.as_str().into(),
                "remote_addr" => self.request.remote_addr.as_str().into(),
                "realip_remote_addr" => self.original_peer.into(),
                "proxy_host" => proxy_host.into(),
                "ssl_protocol" => self.tls_protocol.into(),
                "ssl_cipher" => self.tls_cipher.into(),
                "ssl_curve" => self.tls_curve.into(),
                "proxy_add_x_forwarded_for" => {
                    let mut all = self.request.headers.iter_all("x-forwarded-for");
                    match all.next() {
                        Some(first) => {
                            let mut joined = first.to_owned();
                            for next in all {
                                joined.push_str(", ");
                                joined.push_str(next);
                            }
                            joined.push_str(", ");
                            joined.push_str(&self.request.remote_addr);
                            joined.into()
                        }
                        None => self.request.remote_addr.as_str().into(),
                    }
                }
                _ => key
                    .strip_prefix("http_")
                    .and_then(|s| {
                        self.request
                            .headers
                            .get(&s.replace('_', "-").to_ascii_lowercase())
                    })
                    .map(std::borrow::Cow::Borrowed)
                    .unwrap_or_default(),
            };
            output.push_str(&value);
            rest = &rest[end..];
        }
        output.push_str(rest);
        output
    }
}
