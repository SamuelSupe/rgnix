use super::{
    body::{Counters, RequestGuard},
    upstream::UpstreamIo,
};
use std::{
    io,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

pub(crate) struct Tunnel {
    pub downstream: Downstream,
    pub upstream: Peer,
}

pub(crate) enum Downstream {
    Hyper(hyper::upgrade::OnUpgrade),
    #[cfg(feature = "http3")]
    H3(H3Transport),
}

#[cfg(feature = "http3")]
pub(crate) struct H3Transport {
    pub ready: tokio::sync::oneshot::Receiver<tokio::io::DuplexStream>,
    pub delivered: tokio::sync::oneshot::Receiver<bool>,
    pub write_shutdown: tokio::sync::oneshot::Sender<()>,
}

#[cfg(feature = "http3")]
#[derive(Clone)]
pub(super) struct H3Upgrade(pub Arc<std::sync::Mutex<Option<H3Transport>>>);

#[cfg(feature = "http3")]
#[derive(Clone)]
pub(super) struct H3Accepted {
    pub read: std::time::Duration,
    pub write: std::time::Duration,
}

pub(super) fn downstream<B>(request: &mut http::Request<B>) -> crate::error::Result<Downstream> {
    #[cfg(feature = "http3")]
    if request.version() == http::Version::HTTP_3 {
        return request
            .extensions_mut()
            .remove::<H3Upgrade>()
            .and_then(|upgrade| upgrade.0.lock().unwrap_or_else(|e| e.into_inner()).take())
            .map(Downstream::H3)
            .ok_or_else(|| super::super::error(500, "HTTP/3 tunnel transport missing"));
    }
    Ok(Downstream::Hyper(hyper::upgrade::on(request)))
}

pub(crate) enum Peer {
    Upgrade(hyper::upgrade::OnUpgrade),
    Tcp(tokio::net::TcpStream),
}

trait Io: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Io for T {}

pub(super) async fn run(tunnel: Tunnel, mut guard: Box<RequestGuard>) {
    let deadline = guard.response_deadline();
    let default_timeout = std::time::Duration::from_secs(60);
    let (client_read, client_write, upstream_read, upstream_write) = match guard.ctx.route.as_ref()
    {
        Some(route) => {
            let s = &route.settings;
            (
                s.client_body_timeout,
                s.send_timeout,
                s.read_timeout,
                s.write_timeout,
            )
        }
        None => (
            default_timeout,
            default_timeout,
            default_timeout,
            default_timeout,
        ),
    };
    let upgrade_timeout = client_read.max(client_write);
    let transfer = async {
        #[cfg(feature = "http3")]
        let mut delivered = None;
        #[cfg(feature = "http3")]
        let mut write_shutdown = None;
        let downstream: Box<dyn Io> = match tunnel.downstream {
            Downstream::Hyper(upgrade) => {
                let upgraded = tokio::time::timeout(upgrade_timeout, upgrade)
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "downstream upgrade timed out")
                    })??;
                Box::new(hyper_util::rt::TokioIo::new(upgraded))
            }
            #[cfg(feature = "http3")]
            Downstream::H3(upgrade) => {
                delivered = Some(upgrade.delivered);
                write_shutdown = Some(upgrade.write_shutdown);
                let duplex = tokio::time::timeout(upgrade_timeout, upgrade.ready)
                    .await
                    .map_err(|_| {
                        io::Error::new(
                            io::ErrorKind::TimedOut,
                            "HTTP/3 tunnel acceptance timed out",
                        )
                    })??;
                Box::new(duplex)
            }
        };
        let mut downstream = UpstreamIo::new(
            Counted {
                stream: downstream,
                counts: guard.counts.clone(),
                #[cfg(feature = "http3")]
                write_shutdown,
            },
            client_read,
            client_write,
            false,
        );
        let result = match tunnel.upstream {
            Peer::Upgrade(upstream) => {
                let upgraded = tokio::time::timeout(upstream_read, upstream)
                    .await
                    .map_err(|_| {
                        io::Error::new(io::ErrorKind::TimedOut, "upstream upgrade timed out")
                    })??;
                let mut upstream = UpstreamIo::new(
                    hyper_util::rt::TokioIo::new(upgraded),
                    upstream_read,
                    upstream_write,
                    false,
                );
                tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
            }
            Peer::Tcp(upstream) => {
                let mut upstream = UpstreamIo::new(upstream, upstream_read, upstream_write, false);
                tokio::io::copy_bidirectional(&mut downstream, &mut upstream).await
            }
        };
        drop(downstream);
        result?;
        #[cfg(feature = "http3")]
        if let Some(delivered) = delivered {
            let ok = tokio::time::timeout(client_write, delivered)
                .await
                .map_err(|_| {
                    io::Error::new(io::ErrorKind::TimedOut, "HTTP/3 tunnel delivery timed out")
                })??;
            if !ok {
                return Err("HTTP/3 tunnel response was not delivered".into());
            }
        }
        Ok::<_, super::body::BoxError>(())
    };
    let result = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline.into(), transfer)
            .await
            .unwrap_or_else(|_| {
                Err(io::Error::new(io::ErrorKind::TimedOut, "request deadline exceeded").into())
            }),
        None => transfer.await,
    };
    if let Err(error) = &result {
        guard.error = Some(
            crate::error::Error::explain(
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == std::io::ErrorKind::TimedOut)
                {
                    crate::error::ErrorType::ReadTimedout
                } else {
                    crate::error::ErrorType::ConnectionClosed
                },
                error.to_string(),
            )
            .into_down(),
        );
    }
    guard.finish(result.is_ok());
}

// Count progress as it happens so cancellation and timeouts retain partial bytes.
struct Counted<T> {
    stream: T,
    counts: Arc<Counters>,
    #[cfg(feature = "http3")]
    write_shutdown: Option<tokio::sync::oneshot::Sender<()>>,
}
impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.stream).poll_read(cx, buf);
        self.counts
            .request
            .fetch_add((buf.filled().len() - before) as u64, Ordering::Relaxed);
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.stream).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
            self.counts.response.fetch_add(n as u64, Ordering::Relaxed);
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        #[cfg(feature = "http3")]
        if let Poll::Ready(Ok(())) = result
            && let Some(shutdown) = self.write_shutdown.take()
        {
            let _ = shutdown.send(());
        }
        result
    }
}
