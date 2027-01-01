use super::body::{BoxError, Payload};
use crate::proxy::{Context, Proxy, error, static_files};
use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Response,
    body::{Body, Frame, SizeHint},
};
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context as TaskContext, Poll},
};

pub(super) fn reply(status: u16, text: String, location: Option<String>) -> Response<Payload> {
    let text = if [204, 304].contains(&status) {
        String::new()
    } else {
        text
    };
    let length = text.len();
    let mut response = Response::new(Payload::Full(Full::new(Bytes::from(text))));
    *response.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR);
    response.headers_mut().insert(
        http::header::CONTENT_TYPE,
        http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if ![204, 304].contains(&status) {
        response
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, length.into());
    }
    if let Some(location) = location
        && let Ok(value) = location.parse()
    {
        response.headers_mut().insert(http::header::LOCATION, value);
    }
    response
}

fn finish_structured(
    mut response: Response<Payload>,
    status: u16,
    headers: Vec<(String, String, bool)>,
    length: usize,
) -> Response<Payload> {
    *response.status_mut() =
        http::StatusCode::from_u16(status).unwrap_or(http::StatusCode::FORBIDDEN);
    let mut has_ct = false;
    for (name, val, append) in headers {
        has_ct |= name.eq_ignore_ascii_case("content-type");
        if let (Ok(hn), Ok(hv)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::HeaderValue::from_str(&val),
        ) {
            if append {
                response.headers_mut().append(hn, hv);
            } else {
                response.headers_mut().insert(hn, hv);
            }
        }
    }
    if !has_ct {
        response.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("text/plain; charset=utf-8"),
        );
    }
    if ![204, 304].contains(&status) {
        response
            .headers_mut()
            .insert(http::header::CONTENT_LENGTH, length.into());
    }
    response
}

pub(super) fn reply_structured(
    plugin_reply: crate::proxy::policy::PluginReply,
) -> Response<Payload> {
    let body = if [204, 304].contains(&plugin_reply.status) {
        Vec::new()
    } else {
        plugin_reply.body
    };
    let len = body.len();
    finish_structured(
        Response::new(Payload::Full(Full::new(Bytes::from(body)))),
        plugin_reply.status,
        plugin_reply.headers,
        len,
    )
}

pub(super) fn reply_tarpit(
    status: u16,
    headers: Vec<(String, String, bool)>,
    body: Vec<u8>,
    drip: std::time::Duration,
    max_dur: std::time::Duration,
    permit: crate::defense::deception::TarpitPermit,
) -> Response<Payload> {
    let body = if [204, 304].contains(&status) {
        Vec::new()
    } else {
        body
    };
    let len = body.len();
    let payload = Payload::Tarpit(crate::defense::deception::TarpitBody::new(
        Bytes::from(body),
        drip,
        max_dur,
        permit,
    ));
    finish_structured(Response::new(payload), status, headers, len)
}

#[cfg(test)]
pub(crate) fn test_reply_structured(
    status: u16,
    headers: Vec<(String, String, bool)>,
    body: Vec<u8>,
) -> Response<Payload> {
    reply_structured(crate::proxy::policy::PluginReply {
        status,
        headers,
        body,
    })
}

pub(crate) fn prepare(
    proxy: &Proxy,
    ctx: &mut Context,
    response: &mut Response<Payload>,
) -> crate::error::Result<()> {
    ctx.status = response.status().as_u16();
    if let Some(route) = &ctx.route
        && ctx.execution.is_none()
        && ctx.pending_response_edits.is_none()
        && !route.script.as_ref().is_some_and(|s| s.has_response_hook)
        && ctx.affinity_cookie.is_none()
        && route.settings.gateway.is_none()
        && route.settings.compression.gzip == 0
        && route.settings.compression.brotli == 0
    {
        let prepared = ctx
            .snapshot
            .as_ref()
            .unwrap()
            .hyper
            .as_ref()
            .unwrap()
            .route(proxy.listener, route);
        for (name, value, always) in &prepared.response_headers {
            if *always || crate::proxy::ADD_HEADER_STATUSES.contains(&ctx.status) {
                let value = value.expand(ctx, "")?;
                if !value.is_empty() {
                    response.headers_mut().append(name.clone(), value);
                }
            }
        }
        if !response.status().is_informational() || ctx.status == 101 {
            if let Some(compiled) = &prepared.cors {
                compiled.apply_response_headers(ctx.cors_origin.as_deref(), response.headers_mut());
            } else if let Some(cors) = &route.settings.cors {
                for (name, val) in cors.response_headers(ctx.cors_origin.as_deref()) {
                    if name == http::header::VARY {
                        crate::cors::append_vary_dedup(response.headers_mut(), "Origin");
                    } else {
                        response.headers_mut().insert(name, val);
                    }
                }
            }
        }
        if !ctx.defense_exempt
            && let Some(defense) = route.settings.defense.as_deref()
        {
            defense.apply_response_breadcrumbs(
                &ctx.request.path,
                ctx.status,
                response.headers_mut(),
            );
        }
        return Ok(());
    }
    let empty = Response::new(Payload::Full(Full::new(Bytes::new())));
    let (parts, mut body) = std::mem::replace(response, empty).into_parts();
    let mut head = parts;
    proxy.response_headers(&mut head, ctx)?;
    let policy = ctx.route.as_ref().map(|r| &r.settings.compression);
    let is_upgrade = head.status == http::StatusCode::SWITCHING_PROTOCOLS
        || (ctx.request.method == "CONNECT" && head.status.is_success());
    if !is_upgrade && let Some(policy) = policy.filter(|p| p.gzip > 0 || p.brotli > 0) {
        let headers = ctx.request.headers.http_headers();
        let method = ctx.request.method.parse().unwrap_or(http::Method::GET);
        if let Some(negotiated) =
            crate::compression::negotiate_encoding(&method, &headers, &head, policy)
        {
            let compression =
                crate::compression::Encoder::from_negotiated(negotiated, policy, &mut head)?;
            let inner = std::mem::replace(&mut body, Payload::Full(Full::new(Bytes::new())));
            body = Payload::Stream(Box::pin(Encoded {
                inner,
                compression,
                trailer: None,
                ended: false,
            }));
        } else {
            crate::compression::apply_metadata_headers(&method, &headers, &mut head, policy)?;
        }
    }
    *response = Response::from_parts(head, body);
    Ok(())
}

pub(super) fn opened_non_file_reply(
    opened: static_files::Opened,
    path: &str,
    query: Option<&str>,
) -> Result<static_files::StaticFile, Box<Response<Payload>>> {
    match opened {
        static_files::Opened::File(file) => Ok(file),
        static_files::Opened::Status(status) => Err(Box::new(reply(status, String::new(), None))),
        static_files::Opened::NotFound => Err(Box::new(reply(404, "not found\n".into(), None))),
        static_files::Opened::Forbidden => Err(Box::new(reply(403, "forbidden\n".into(), None))),
        static_files::Opened::Directory => {
            let query = query.unwrap_or("");
            let q = if query.is_empty() {
                String::new()
            } else {
                format!("?{query}")
            };
            Err(Box::new(reply(
                301,
                String::new(),
                Some(format!("{}/{q}", crate::proxy::encode_path(path))),
            )))
        }
    }
}

pub(super) fn static_file_body(
    file: std::fs::File,
    start: u64,
    length: u64,
    empty: bool,
    sendfile: bool,
    initial: Option<Bytes>,
) -> Payload {
    if empty {
        Payload::Full(Full::new(Bytes::new()))
    } else if let Some(initial) = initial {
        Payload::Full(Full::new(initial))
    } else if cfg!(target_os = "linux") && sendfile {
        #[cfg(target_os = "linux")]
        {
            Payload::SendFile(hyper::ext::SendFile {
                file: Arc::new(file),
                offset: start,
                length,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            unreachable!()
        }
    } else {
        super::buffering::file_payload_std(file, start, length, ())
    }
}

pub(super) async fn file(
    ctx: &Context,
    route: Arc<crate::model::Route>,
    sendfile: bool,
) -> crate::error::Result<Response<Payload>> {
    if !["GET", "HEAD"].contains(&ctx.request.method.as_str()) {
        return Ok(reply(405, "method not allowed\n".into(), None));
    }
    let path = match &ctx.edits.path {
        Some(path) => {
            crate::proxy::normalize_decoded_path(path).map_err(|e| error(400, e.to_string()))?
        }
        None => ctx.request.path.clone(),
    };
    let prefetch = !sendfile
        && ctx.request.method == "GET"
        && !["range", "if-none-match", "if-modified-since"]
            .iter()
            .any(|name| ctx.request.headers.contains_key(name));
    #[cfg(all(target_os = "linux", feature = "io-uring"))]
    let uring_res =
        static_files::try_open_route_uring(&route.settings, &path, route.matcher.path(), prefetch)
            .await;
    #[cfg(not(all(target_os = "linux", feature = "io-uring")))]
    let uring_res: Option<std::io::Result<(static_files::Opened, Option<Bytes>)>> = None;
    let (opened, initial) = match uring_res {
        Some(res) => res.map_err(|_| error(500, "file access failed"))?,
        None => {
            let open_path = path.clone();
            tokio::task::spawn_blocking(move || {
                let mut opened =
                    static_files::open_route(&route.settings, &open_path, route.matcher.path())?;
                let initial = if prefetch
                    && let static_files::Opened::File(file) = &mut opened
                    && file.length <= 65536
                {
                    let mut buffer = vec![0; file.length as usize];
                    std::io::Read::read_exact(&mut file.file, &mut buffer)?;
                    Some(Bytes::from(buffer))
                } else {
                    None
                };
                Ok::<_, std::io::Error>((opened, initial))
            })
            .await
            .map_err(|e| error(500, e.to_string()))?
            .map_err(|_| error(500, "file access failed"))?
        }
    };
    let query = ctx.edits.query.as_deref().unwrap_or(&ctx.request.query);
    let file = match opened_non_file_reply(opened, &path, Some(query)) {
        Ok(file) => file,
        Err(resp) => return Ok(*resp),
    };
    let selected = static_files::select(&file, &ctx.request.headers)?;
    let empty = ctx.request.method == "HEAD"
        || selected.response.status == http::StatusCode::NOT_MODIFIED
        || selected.length == 0;
    let body = static_file_body(
        file.file,
        selected.start,
        selected.length,
        empty,
        sendfile,
        initial,
    );
    let mut response = Response::new(body);
    *response.status_mut() = selected.response.status;
    *response.headers_mut() = selected.response.headers.clone();
    Ok(response)
}

struct Encoded {
    inner: Payload,
    compression: crate::compression::Encoder,
    trailer: Option<Frame<Bytes>>,
    ended: bool,
}
impl Body for Encoded {
    type Data = Bytes;
    type Error = BoxError;
    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        if let Some(trailer) = self.trailer.take() {
            return Poll::Ready(Some(Ok(trailer)));
        }
        if self.ended {
            return Poll::Ready(None);
        }
        loop {
            let frame = std::task::ready!(Pin::new(&mut self.inner).poll_frame(cx));
            let data = match frame {
                Some(Ok(frame)) => match frame.into_data() {
                    Ok(data) => {
                        self.ended = self.inner.is_end_stream();
                        if data.is_empty() && !self.ended {
                            continue;
                        }
                        Some(data)
                    }
                    Err(trailer) => {
                        self.trailer = Some(trailer);
                        self.ended = true;
                        None
                    }
                },
                Some(Err(error)) => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(error)));
                }
                None => {
                    self.ended = true;
                    None
                }
            };
            let ended = self.ended;
            let encoded = match self.compression.encode(data.as_ref(), ended) {
                Ok(encoded) => encoded,
                Err(error) => {
                    self.ended = true;
                    return Poll::Ready(Some(Err(error.into())));
                }
            };
            if !encoded.is_empty() {
                return Poll::Ready(Some(Ok(Frame::data(encoded))));
            }
            if self.ended {
                return Poll::Ready(self.trailer.take().map(Ok));
            }
        }
    }
    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
    fn is_end_stream(&self) -> bool {
        self.ended && self.trailer.is_none()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use std::io::Read;

    fn encoded(inner: Payload, encoding: &str) -> Encoded {
        let policy = crate::compression::Compression {
            gzip: 3,
            brotli: 4,
            ..Default::default()
        };
        let compression = crate::compression::Encoder::new(
            encoding,
            &policy,
            &mut crate::headers::response(200).unwrap(),
        )
        .unwrap();
        Encoded {
            inner,
            compression,
            trailer: None,
            ended: false,
        }
    }
    fn decode(encoding: &str, data: &[u8]) -> Vec<u8> {
        let mut output = Vec::new();
        if encoding == "gzip" {
            flate2::read::GzDecoder::new(data)
                .read_to_end(&mut output)
                .unwrap();
        } else {
            brotli::Decompressor::new(data, 4096)
                .read_to_end(&mut output)
                .unwrap();
        }
        output
    }

    #[tokio::test]
    async fn terminal_compressed_frame_completes_the_representation() {
        let expected = Bytes::from(vec![b'x'; 64 * 1024]);
        for encoding in ["gzip", "br"] {
            let mut body = encoded(Payload::Full(Full::new(expected.clone())), encoding);
            let frame = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert!(
                body.is_end_stream(),
                "{encoding} needs an unnecessary extra poll"
            );
            assert_eq!(decode(encoding, &frame), expected);
            assert!(body.frame().await.is_none());
        }
    }

    #[tokio::test]
    async fn empty_upstream_frames_do_not_create_compressed_progress() {
        for encoding in ["gzip", "br"] {
            let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
            let stream = futures::stream::unfold(rx, |mut rx| async {
                rx.recv().await.map(|f| (Ok::<_, BoxError>(f), rx))
            });
            let mut body = encoded(
                Payload::Stream(Box::pin(http_body_util::StreamBody::new(stream))),
                encoding,
            );
            tx.send(Frame::data(Bytes::new())).unwrap();
            assert!(
                tokio::time::timeout(std::time::Duration::from_millis(20), body.frame())
                    .await
                    .is_err(),
                "{encoding} emitted bytes for an empty upstream frame"
            );
            tx.send(Frame::data(Bytes::from_static(b"payload")))
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert("x-checksum", http::HeaderValue::from_static("complete"));
            tx.send(Frame::trailers(trailers.clone())).unwrap();
            drop(tx);
            let received = body.collect().await.unwrap();
            assert_eq!(received.trailers(), Some(&trailers));
            assert_eq!(decode(encoding, &received.to_bytes()), b"payload");
        }
    }
}
