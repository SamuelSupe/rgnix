use std::{
    error::Error as StdError,
    future::Future,
    marker::Unpin,
    pin::Pin,
    task::{Context, Poll},
};

use crate::rt::{Read, Write};
use bytes::{Buf, Bytes};
use futures_core::ready;
use http::Request;

use super::{Http1Transaction, Wants};
use crate::body::{Body, DecodedLength, Incoming as IncomingBody};
#[cfg(feature = "client")]
use crate::client::dispatch::TrySendError;
use crate::common::task;
use crate::proto::{BodyLength, Conn, Dispatched, MessageHead, RequestHead};
use crate::upgrade::OnUpgrade;

#[cfg(all(feature = "client", feature = "rgnix-extensions"))]
mod inline;
#[cfg(all(feature = "client", feature = "rgnix-extensions"))]
pub(crate) use inline::InlineClient;

pub(crate) struct Dispatcher<D, Bs: Body, I, T> {
    conn: Conn<I, Bs::Data, T>,
    dispatch: D,
    body_tx: SenderDropGuard,
    body_rx: Pin<Box<Option<Bs>>>,
    is_closing: bool,
}

pub(crate) trait Dispatch {
    type PollItem;
    type PollBody;
    type PollError;
    type RecvItem;
    fn poll_msg(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<(Self::PollItem, Self::PollBody), Self::PollError>>>;
    fn recv_msg(&mut self, msg: crate::Result<(Self::RecvItem, IncomingBody)>)
        -> crate::Result<()>;
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ()>>;
    fn should_poll(&self) -> bool;
    fn on_flush(&mut self, _ready: bool) {}
    #[cfg(feature = "client")]
    fn take_on_informational(&mut self) -> Option<crate::ext::OnInformational> {
        None
    }
    #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
    fn poll_informational(&mut self, _cx: &mut Context<'_>) -> Poll<Option<http::Response<()>>> {
        Poll::Ready(None)
    }
    #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
    fn finish_informational(&mut self) {}
    #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
    fn has_queued_informational(&self) -> bool {
        false
    }
    #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
    fn informational_needs_waker(&self) -> bool {
        true
    }
}

cfg_server! {
    use crate::service::HttpService;

    pub(crate) struct Server<S: HttpService<B>, B> {
        in_flight: Pin<Box<Option<S::Future>>>,
        pub(crate) service: S,
        #[cfg(feature = "rgnix-extensions")]
        informational: Option<crate::ext::send_informational::Receiver>,
        #[cfg(feature = "rgnix-extensions")]
        external_informational: bool,
    }
}

cfg_client! {
    pin_project_lite::pin_project! {
        pub(crate) struct Client<B> {
            callback: Option<crate::client::dispatch::Callback<Request<B>, http::Response<IncomingBody>>>,
            #[pin]
            rx: ClientRx<B>,
            rx_closed: bool,
        }
    }

    type ClientRx<B> = crate::client::dispatch::Receiver<Request<B>, http::Response<IncomingBody>>;
}

impl<D, Bs, I, T> Dispatcher<D, Bs, I, T>
where
    D: Dispatch<
            PollItem = MessageHead<T::Outgoing>,
            PollBody = Bs,
            RecvItem = MessageHead<T::Incoming>,
        > + Unpin,
    D::PollError: Into<Box<dyn StdError + Send + Sync>>,
    I: Read + Write + Unpin,
    T: Http1Transaction + Unpin,
    Bs: Body + 'static,
    Bs::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    pub(crate) fn new(dispatch: D, conn: Conn<I, Bs::Data, T>) -> Self {
        Dispatcher {
            conn,
            dispatch,
            body_tx: SenderDropGuard::none(),
            body_rx: Box::pin(None),
            is_closing: false,
        }
    }

    #[cfg(feature = "server")]
    pub(crate) fn disable_keep_alive(&mut self) {
        self.conn.disable_keep_alive();

        // If keep alive has been disabled and no read or write has been seen on
        // the connection yet, we must be in a state where the server is being asked to
        // shut down before any data has been seen on the connection
        if self.conn.is_write_closed() || self.conn.has_initial_read_write_state() {
            self.close();
        }
    }

    pub(crate) fn into_inner(self) -> (I, Bytes, D) {
        let (io, buf) = self.conn.into_inner();
        (io, buf, self.dispatch)
    }

    /// Run this dispatcher until HTTP says this connection is done,
    /// but don't call `Write::shutdown` on the underlying IO.
    ///
    /// This is useful for old-style HTTP upgrades, but ignores
    /// newer-style upgrade API.
    pub(crate) fn poll_without_shutdown(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<crate::Result<()>> {
        Pin::new(self).poll_catch(cx, false).map_ok(|ds| {
            if let Dispatched::Upgrade(pending) = ds {
                pending.manual();
            }
        })
    }

    fn poll_catch(
        &mut self,
        cx: &mut Context<'_>,
        should_shutdown: bool,
    ) -> Poll<crate::Result<Dispatched>> {
        Poll::Ready(ready!(self.poll_inner(cx, should_shutdown)).or_else(|e| {
            // Be sure to alert a streaming body of the failure with a
            // more specific error than the drop guard would provide.
            if let Some(mut body) = self.body_tx.take() {
                body.send_error(crate::Error::new_body("connection error"));
            }
            // An error means we're shutting down either way.
            // We just try to give the error to the user,
            // and close the connection with an Ok. If we
            // cannot give it to the user, then return the Err.
            self.dispatch.recv_msg(Err(e))?;
            Ok(Dispatched::Shutdown)
        }))
    }

    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        should_shutdown: bool,
    ) -> Poll<crate::Result<Dispatched>> {
        ready!(self.poll_loop(cx))?;

        if self.is_done() {
            if let Some(pending) = self.conn.pending_upgrade() {
                self.conn.take_error()?;
                return Poll::Ready(Ok(Dispatched::Upgrade(pending)));
            } else if should_shutdown {
                ready!(self.conn.poll_shutdown(cx)).map_err(crate::Error::new_shutdown)?;
            }
            self.conn.take_error()?;
            Poll::Ready(Ok(Dispatched::Shutdown))
        } else {
            Poll::Pending
        }
    }

    fn poll_loop(&mut self, cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        // Limit the looping on this connection, in case it is ready far too
        // often, so that other futures don't starve.
        //
        // 16 was chosen arbitrarily, as that is number of pipelined requests
        // benchmarks often use. Perhaps it should be a config option instead.
        for _ in 0..16 {
            let _ = self.poll_read(cx)?;
            let write_ready = self.poll_write(cx)?.is_ready();
            let flush_ready = self.poll_flush(cx)?.is_ready();

            // If we can write more body and the connection is ready, we should
            // write again. If we return `Ready(Ok(())` here, we will yield
            // without a guaranteed wake-up from the write side of the connection.
            // This would lead to a deadlock if we also don't expect reads.
            let wants_write_again = self.can_write_again() && (write_ready || flush_ready);

            // This could happen if reading paused before blocking on IO,
            // such as getting to the end of a framed message, but then
            // writing/flushing set the state back to Init. In that case,
            // if the read buffer still had bytes, we'd want to try poll_read
            // again, or else we wouldn't ever be woken up again.
            //
            // Using this instead of task::current() and notify() inside
            // the Conn is noticeably faster in pipelined benchmarks.
            let wants_read_again = self.conn.wants_read_again();

            // If we cannot write or read again, we yield and rely on the
            // wake-up from the connection futures.
            if !(wants_write_again || wants_read_again) {
                return Poll::Ready(Ok(()));
            }

            // If we are continuing only because "wants_write_again", re-check whether a second
            // write poll can make progress. `poll_flush` can be ready even when there is no
            // buffered data and the request body is still pending, so relying on the previous
            // readiness can hot-loop.
            if !wants_read_again && wants_write_again {
                // Write was previously pending, but may have become ready since polling flush, so
                // we need to check it again. If it is still pending, it is safe to yield and rely
                // on wake-up from the connection futures.
                if self.poll_write(cx)?.is_pending() {
                    // That write can have buffered bytes before going pending: a body that
                    // reached end-of-stream between the two write polls buffers the end of the
                    // message here, and then the write goes pending on the *next* message.
                    // Yielding without flushing would strand those bytes in the write buffer
                    // until the peer gives up, since the wake-ups we then rely on are for
                    // reads. Flush what was just buffered before yielding.
                    if self.conn.has_buffered_write() {
                        let _ = self.poll_flush(cx)?;
                    }
                    return Poll::Ready(Ok(()));
                }
            }
        }
        trace!("poll_loop yielding (self = {:p})", self);
        task::yield_now(cx).map(|never| match never {})
    }

    fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        loop {
            if self.is_closing {
                return Poll::Ready(Ok(()));
            } else if self.conn.can_read_head() {
                ready!(self.poll_read_head(cx))?;
            } else if let Some(mut body) = self.body_tx.take() {
                if self.conn.can_read_body() {
                    match body.poll_ready(cx) {
                        Poll::Ready(Ok(())) => (),
                        Poll::Pending => {
                            self.body_tx.set(body);
                            return Poll::Pending;
                        }
                        Poll::Ready(Err(_canceled)) => {
                            // user doesn't care about the body
                            // so we should stop reading
                            trace!("body receiver dropped before eof, draining or closing");
                            self.conn.poll_drain_or_close_read(cx);
                            continue;
                        }
                    }
                    match self.conn.poll_read_body(cx) {
                        Poll::Ready(Some(Ok(frame))) => {
                            if frame.is_data() {
                                let chunk = frame.into_data().unwrap_or_else(|_| unreachable!());
                                match body.try_send_data(chunk) {
                                    Ok(()) => {
                                        self.body_tx.set(body);
                                    }
                                    Err(_canceled) => {
                                        if self.conn.can_read_body() {
                                            trace!("body receiver dropped before eof, closing");
                                            self.conn.close_read();
                                        }
                                    }
                                }
                            } else if frame.is_trailers() {
                                let trailers =
                                    frame.into_trailers().unwrap_or_else(|_| unreachable!());
                                match body.try_send_trailers(trailers) {
                                    Ok(()) => {
                                        self.body_tx.set(body);
                                    }
                                    Err(_canceled) => {
                                        if self.conn.can_read_body() {
                                            trace!("body receiver dropped before eof, closing");
                                            self.conn.close_read();
                                        }
                                    }
                                }
                            } else {
                                // we should have dropped all unknown frames in poll_read_body
                                error!("unexpected frame");
                            }
                        }
                        Poll::Ready(None) => {
                            // just drop, the body will close automatically
                        }
                        Poll::Pending => {
                            self.body_tx.set(body);
                            return Poll::Pending;
                        }
                        Poll::Ready(Some(Err(e))) => {
                            body.send_error(crate::Error::new_body(e));
                        }
                    }
                } else {
                    // just drop, the body will close automatically
                }
            } else {
                return self.conn.poll_read_keep_alive(cx);
            }
        }
    }

    fn poll_read_head(&mut self, cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        // can dispatch receive, or does it still care about other incoming message?
        if let Ok(()) = ready!(self.dispatch.poll_ready(cx)) {
        } else {
            trace!("dispatch no longer receiving messages");
            self.close();
            return Poll::Ready(Ok(()));
        }

        // dispatch is ready for a message, try to read one
        match ready!(self.conn.poll_read_head(cx)) {
            Some(Ok((mut head, body_len, wants))) => {
                let body = match body_len {
                    DecodedLength::ZERO => IncomingBody::empty(),
                    other => {
                        #[cfg(all(feature = "rgnix-full-body", feature = "client"))]
                        let complete = if !wants.contains(Wants::UPGRADE)
                            && !wants.contains(Wants::EXPECT)
                            && !head.headers.contains_key(http::header::TRAILER)
                        {
                            self.conn.try_read_full_body(cx, other)
                        } else {
                            None
                        };
                        #[cfg(not(all(feature = "rgnix-full-body", feature = "client")))]
                        let complete: Option<bytes::Bytes> = None;
                        match complete {
                            #[cfg(all(feature = "rgnix-full-body", feature = "client"))]
                            Some(bytes) => IncomingBody::full(bytes),
                            _ => {
                                let (tx, rx) =
                                    IncomingBody::new_channel(other, wants.contains(Wants::EXPECT));
                                self.body_tx.set(tx);
                                rx
                            }
                        }
                    }
                };
                if wants.contains(Wants::UPGRADE) {
                    let upgrade = self.conn.on_upgrade();
                    debug_assert!(!upgrade.is_none(), "empty upgrade");
                    debug_assert!(
                        head.extensions.get::<OnUpgrade>().is_none(),
                        "OnUpgrade already set"
                    );
                    head.extensions.insert(upgrade);
                }
                self.dispatch.recv_msg(Ok((head, body)))?;
                Poll::Ready(Ok(()))
            }
            Some(Err(err)) => {
                debug!("read_head error: {}", err);
                self.dispatch.recv_msg(Err(err))?;
                // if here, the dispatcher gave the user the error
                // somewhere else. we still need to shutdown, but
                // not as a second error.
                self.close();
                Poll::Ready(Ok(()))
            }
            None => {
                // read eof, the write side will have been closed too unless
                // allow_read_close was set to true, in which case just do
                // nothing...
                debug_assert!(self.conn.is_read_closed());
                if self.conn.is_write_closed() {
                    self.close();
                }
                Poll::Ready(Ok(()))
            }
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        loop {
            if self.is_closing {
                return Poll::Ready(Ok(()));
            } else if self.body_rx.is_none()
                && self.conn.can_write_head()
                && self.dispatch.should_poll()
            {
                #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
                if T::is_server() {
                    crate::ext::clear_pending_pre_encoded_head();
                }
                let message = Pin::new(&mut self.dispatch).poll_msg(cx);
                #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
                let pre_encoded = if T::is_server() && message.is_ready() {
                    crate::ext::take_pending_pre_encoded_head()
                } else {
                    None
                };
                #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
                if (self.dispatch.informational_needs_waker() && !message.is_ready())
                    || self.dispatch.has_queued_informational()
                {
                    for _ in 0..4 {
                        match self.dispatch.poll_informational(cx) {
                            Poll::Ready(Some(response)) => self.conn.write_informational(response),
                            _ => break,
                        }
                    }
                }
                #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
                if message.is_ready() {
                    self.dispatch.finish_informational();
                }
                if let Some(msg) = ready!(message) {
                    #[allow(unused_mut)]
                    let (mut head, body) = msg.map_err(crate::Error::new_user_service)?;
                    #[cfg(all(feature = "rgnix-extensions", target_os = "linux"))]
                    if let Some(file) = head.extensions.remove::<crate::ext::SendFile>() {
                        if head.headers.contains_key(http::header::TRANSFER_ENCODING)
                            || crate::headers::content_length_parse_all(&head.headers) != Some(file.length) {
                            return Poll::Ready(Err(crate::Error::new_user_header()));
                        }
                        self.conn.write_head(head, Some(BodyLength::Known(file.length)));
                        self.conn.write_file(file);
                        self.body_rx.set(None);
                        continue;
                    }

                    let body_type = if body.is_end_stream() {
                        self.body_rx.set(None);
                        None
                    } else {
                        let btype = body
                            .size_hint()
                            .exact()
                            .map(BodyLength::Known)
                            .or(Some(BodyLength::Unknown));
                        self.body_rx.set(Some(body));
                        btype
                    };
                    #[cfg(all(feature = "server", feature = "rgnix-extensions"))]
                    if let Some(pre) = pre_encoded {
                        self.conn.write_head_pre_encoded(head, body_type, pre);
                    } else {
                        self.conn.write_head(head, body_type);
                    }
                    #[cfg(not(all(feature = "server", feature = "rgnix-extensions")))]
                    self.conn.write_head(head, body_type);
                    #[cfg(feature = "client")]
                    if let Some(info) = self.dispatch.take_on_informational() {
                        if !self.conn.is_write_closed() {
                            self.conn.set_on_informational(info);
                        }
                    }
                } else {
                    self.close();
                    return Poll::Ready(Ok(()));
                }
            } else if !self.conn.can_buffer_body() {
                ready!(self.poll_flush(cx))?;
            } else {
                // A new scope is needed :(
                if let (Some(mut body), clear_body) =
                    OptGuard::new(self.body_rx.as_mut()).guard_mut()
                {
                    debug_assert!(!*clear_body, "opt guard defaults to keeping body");
                    if !self.conn.can_write_body() {
                        trace!(
                            "no more write body allowed, user body is_end_stream = {}",
                            body.is_end_stream(),
                        );
                        *clear_body = true;
                        continue;
                    }

                    let item = ready!(body.as_mut().poll_frame(cx));
                    if let Some(item) = item {
                        let frame = item.map_err(|e| {
                            *clear_body = true;
                            crate::Error::new_user_body(e)
                        })?;

                        if frame.is_data() {
                            let chunk = frame.into_data().unwrap_or_else(|_| unreachable!());
                            let eos = body.is_end_stream();
                            if eos {
                                *clear_body = true;
                                if chunk.remaining() == 0 {
                                    trace!("discarding empty chunk");
                                    self.conn.end_body()?;
                                } else {
                                    self.conn.write_body_and_end(chunk);
                                }
                            } else {
                                if chunk.remaining() == 0 {
                                    trace!("discarding empty chunk");
                                    continue;
                                }
                                self.conn.write_body(chunk);
                            }
                        } else if frame.is_trailers() {
                            *clear_body = true;
                            self.conn.write_trailers(
                                frame.into_trailers().unwrap_or_else(|_| unreachable!()),
                            );
                        } else {
                            trace!("discarding unknown frame");
                        }
                    } else {
                        *clear_body = true;
                        self.conn.end_body()?;
                    }
                } else {
                    // If there's no body_rx, end the body
                    if self.conn.can_write_body() {
                        self.conn.end_body()?;
                    } else {
                        return Poll::Pending;
                    }
                }
            }
        }
    }

    fn poll_flush(&mut self, cx: &mut Context<'_>) -> Poll<crate::Result<()>> {
        let result = self.conn.poll_flush(cx).map_err(|err| {
            debug!("error writing: {}", err);
            crate::Error::new_body_write(err)
        });
        self.dispatch.on_flush(matches!(&result, Poll::Ready(Ok(()))));
        result
    }

    fn close(&mut self) {
        self.is_closing = true;
        self.conn.close_read();
        self.conn.close_write();
    }

    /// If there is pending data in `body_rx`, and the connection is still in a body-writing state,
    /// we can make progress writing if the connection is ready.
    fn can_write_again(&mut self) -> bool {
        !self.is_closing && self.body_rx.is_some() && self.conn.can_write_body()
    }

    fn is_done(&self) -> bool {
        if self.is_closing {
            return true;
        }

        let read_done = self.conn.is_read_closed();

        if !T::should_read_first() && read_done {
            // a client that cannot read may was well be done.
            true
        } else {
            let write_done = !self.conn.has_send_file()
                && (self.conn.is_write_closed()
                    || (!self.dispatch.should_poll() && self.body_rx.is_none()));
            read_done && write_done
        }
    }
}

impl<D, Bs, I, T> Future for Dispatcher<D, Bs, I, T>
where
    D: Dispatch<
            PollItem = MessageHead<T::Outgoing>,
            PollBody = Bs,
            RecvItem = MessageHead<T::Incoming>,
        > + Unpin,
    D::PollError: Into<Box<dyn StdError + Send + Sync>>,
    I: Read + Write + Unpin,
    T: Http1Transaction + Unpin,
    Bs: Body + 'static,
    Bs::Error: Into<Box<dyn StdError + Send + Sync>>,
{
    type Output = crate::Result<Dispatched>;

    #[inline]
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        self.poll_catch(cx, true)
    }
}

// ===== impl OptGuard =====

/// A drop guard to allow a mutable borrow of an Option while being able to
/// set whether the `Option` should be cleared on drop.
struct OptGuard<'a, T>(Pin<&'a mut Option<T>>, bool);

impl<'a, T> OptGuard<'a, T> {
    fn new(pin: Pin<&'a mut Option<T>>) -> Self {
        OptGuard(pin, false)
    }

    fn guard_mut(&mut self) -> (Option<Pin<&mut T>>, &mut bool) {
        (self.0.as_mut().as_pin_mut(), &mut self.1)
    }
}

impl<T> Drop for OptGuard<'_, T> {
    fn drop(&mut self) {
        if self.1 {
            self.0.set(None);
        }
    }
}

// ===== impl SenderDropGuard =====

/// A drop guard for the body `Sender`.
///
/// If the `Dispatcher` future is dropped (e.g. the runtime driving the
/// connection is shut down) while it still owns a body `Sender`, the guard
/// sends an incomplete-message error so the receiver sees an error instead
/// of a silent, clean end-of-stream.
struct SenderDropGuard(Option<crate::body::Sender>);

impl SenderDropGuard {
    fn none() -> Self {
        SenderDropGuard(None)
    }

    fn set(&mut self, sender: crate::body::Sender) {
        self.0 = Some(sender);
    }

    fn take(&mut self) -> Option<crate::body::Sender> {
        self.0.take()
    }
}

impl Drop for SenderDropGuard {
    fn drop(&mut self) {
        if let Some(mut sender) = self.0.take() {
            sender.send_error(crate::Error::new_incomplete());
        }
    }
}

// ===== impl Server =====

cfg_server! {
    impl<S, B> Server<S, B>
    where
        S: HttpService<B>,
    {
        pub(crate) fn new(service: S) -> Server<S, B> {
            Server {
                in_flight: Box::pin(None),
                #[cfg(feature = "rgnix-extensions")]
                informational: None,
                #[cfg(feature = "rgnix-extensions")]
                external_informational: false,
                service,
            }
        }

        #[cfg(feature = "rgnix-extensions")]
        pub(crate) fn with_informational(
            service: S,
            informational: crate::ext::send_informational::Receiver,
        ) -> Server<S, B> {
            Server {
                in_flight: Box::pin(None),
                informational: Some(informational),
                external_informational: true,
                service,
            }
        }

        pub(crate) fn into_service(self) -> S {
            self.service
        }
    }

    // Service is never pinned
    impl<S: HttpService<B>, B> Unpin for Server<S, B> {}

    impl<S, Bs> Dispatch for Server<S, IncomingBody>
    where
        S: HttpService<IncomingBody, ResBody = Bs>,
        S::Error: Into<Box<dyn StdError + Send + Sync>>,
        Bs: Body,
    {
        type PollItem = MessageHead<http::StatusCode>;
        type PollBody = Bs;
        type PollError = S::Error;
        type RecvItem = RequestHead;

        fn poll_msg(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<(Self::PollItem, Self::PollBody), Self::PollError>>> {
            let mut this = self.as_mut();
            let ret = if let Some(fut) = &mut this.in_flight.as_mut().as_pin_mut() {
                let resp = ready!(fut.as_mut().poll(cx)?);
                let (parts, body) = resp.into_parts();
                let head = MessageHead {
                    version: parts.version,
                    subject: parts.status,
                    headers: parts.headers,
                    extensions: parts.extensions,
                };
                Poll::Ready(Some(Ok((head, body))))
            } else {
                unreachable!("poll_msg shouldn't be called if no inflight");
            };

            // Since in_flight finished, remove it
            this.in_flight.set(None);
            ret
        }

        fn recv_msg(&mut self, msg: crate::Result<(Self::RecvItem, IncomingBody)>) -> crate::Result<()> {
            let (msg, body) = msg?;
            let mut req = Request::new(body);
            *req.method_mut() = msg.subject.0;
            *req.uri_mut() = msg.subject.1;
            *req.headers_mut() = msg.headers;
            *req.version_mut() = msg.version;
            *req.extensions_mut() = msg.extensions;
            #[cfg(feature = "rgnix-extensions")]
            if self.external_informational {
                if let Some(receiver) = self.informational.as_mut() {
                    receiver.begin_external_request();
                }
            } else {
                let sender = match self.informational.as_mut() {
                    Some(receiver) => receiver.begin_request(),
                    None => {
                        let (sender, receiver) = crate::ext::send_informational::channel();
                        self.informational = Some(receiver);
                        sender
                    }
                };
                sender.reuse_extensions(req.extensions_mut());
                req.extensions_mut().insert(sender);
            }
            let fut = self.service.call(req);
            self.in_flight.set(Some(fut));
            Ok(())
        }

        fn poll_ready(&mut self, _cx: &mut Context<'_>) -> Poll<Result<(), ()>> {
            if self.in_flight.is_some() {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn should_poll(&self) -> bool {
            self.in_flight.is_some()
        }
        #[cfg(feature = "rgnix-extensions")]
        fn poll_informational(&mut self, cx: &mut Context<'_>) -> Poll<Option<http::Response<()>>> {
            self.informational.as_mut().map_or(Poll::Ready(None), |rx| rx.poll_recv(cx))
        }
        #[cfg(feature = "rgnix-extensions")]
        fn finish_informational(&mut self) {
            if let Some(receiver) = self.informational.as_mut() {
                receiver.end_request();
            }
        }
        #[cfg(feature = "rgnix-extensions")]
        fn has_queued_informational(&self) -> bool {
            self.informational
                .as_ref()
                .is_some_and(crate::ext::send_informational::Receiver::has_queued)
        }
        #[cfg(feature = "rgnix-extensions")]
        fn informational_needs_waker(&self) -> bool {
            self.informational
                .as_ref()
                .is_some_and(crate::ext::send_informational::Receiver::needs_waker)
        }
    }
}

// ===== impl Client =====

cfg_client! {
    use std::convert::Infallible;

    impl<B> Client<B> {
        pub(crate) fn new(rx: ClientRx<B>) -> Client<B> {
            Client {
                callback: None,
                rx,
                rx_closed: false,
            }
        }
    }

    impl<B> Dispatch for Client<B>
    where
        B: Body,
    {
        type PollItem = RequestHead;
        type PollBody = B;
        type PollError = Infallible;
        type RecvItem = crate::proto::ResponseHead;

        fn poll_msg(
            mut self: Pin<&mut Self>,
            cx: &mut Context<'_>,
        ) -> Poll<Option<Result<(Self::PollItem, Self::PollBody), Infallible>>> {
            let mut this = self.as_mut();
            debug_assert!(!this.rx_closed);
            match this.rx.poll_recv(cx) {
                Poll::Ready(Some((req, mut cb))) => {
                    // check that future hasn't been canceled already
                    match cb.poll_canceled(cx) {
                        Poll::Ready(()) => {
                            trace!("request canceled");
                            Poll::Ready(None)
                        }
                        Poll::Pending => {
                            let (parts, body) = req.into_parts();
                            let head = RequestHead {
                                version: parts.version,
                                subject: crate::proto::RequestLine(parts.method, parts.uri),
                                headers: parts.headers,
                                extensions: parts.extensions,
                            };
                            this.callback = Some(cb);
                            Poll::Ready(Some(Ok((head, body))))
                        }
                    }
                }
                Poll::Ready(None) => {
                    // user has dropped sender handle
                    trace!("client tx closed");
                    this.rx_closed = true;
                    Poll::Ready(None)
                }
                Poll::Pending => Poll::Pending,
            }
        }

        fn recv_msg(&mut self, msg: crate::Result<(Self::RecvItem, IncomingBody)>) -> crate::Result<()> {
            match msg {
                Ok((msg, body)) => {
                    if let Some(cb) = self.callback.take() {
                        let res = msg.into_response(body);
                        cb.send(Ok(res));
                        Ok(())
                    } else {
                        // Getting here is likely a bug! An error should have happened
                        // in Conn::require_empty_read() before ever parsing a
                        // full message!
                        Err(crate::Error::new_unexpected_message())
                    }
                }
                Err(err) => {
                    if let Some(cb) = self.callback.take() {
                        cb.send(Err(TrySendError {
                            error: err,
                            message: None,
                        }));
                        Ok(())
                    } else if !self.rx_closed {
                        self.rx.close();
                        if let Some((req, cb)) = self.rx.try_recv() {
                            trace!("canceling queued request with connection error: {}", err);
                            // in this case, the message was never even started, so it's safe to tell
                            // the user that the request was completely canceled
                            cb.send(Err(TrySendError {
                                error: crate::Error::new_canceled().with(err),
                                message: Some(req),
                            }));
                            Ok(())
                        } else {
                            Err(err)
                        }
                    } else {
                        Err(err)
                    }
                }
            }
        }

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), ()>> {
            match &mut self.callback {
                Some(cb) => match cb.poll_canceled(cx) {
                    Poll::Ready(()) => {
                        trace!("callback receiver has dropped");
                        Poll::Ready(Err(()))
                    }
                    Poll::Pending => Poll::Ready(Ok(())),
                },
                None => Poll::Ready(Err(())),
            }
        }

        fn should_poll(&self) -> bool {
            self.callback.is_none()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::common::io::Compat;
    use crate::proto::h1::ClientTransaction;
    use std::time::Duration;

    #[cfg(feature = "rgnix-full-body")]
    #[tokio::test]
    async fn buffered_response_consumption_and_connection_reuse() {
        use http_body_util::BodyExt;

        for size in [1, 1024, 8192, 8193] {
            let payload = vec![b'x'; size];
            let mut response =
                format!("HTTP/1.1 200 OK\r\ncontent-length: {size}\r\n\r\n").into_bytes();
            response.extend_from_slice(&payload);
            let io = tokio_test::io::Builder::new()
                .write(b"GET / HTTP/1.1\r\n\r\n")
                .read(&response)
                .write(b"GET / HTTP/1.1\r\n\r\n")
                .read(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\nend")
                .build();
            let (mut tx, rx) = crate::client::dispatch::channel();
            let mut conn = Conn::<_, bytes::Bytes, ClientTransaction>::new(Compat::new(io));
            conn.set_read_buf_exact_size(16384);
            let task = tokio::spawn(Dispatcher::new(Client::new(rx), conn));
            let res = tx
                .try_send(crate::Request::new(IncomingBody::empty()))
                .unwrap()
                .await
                .unwrap()
                .unwrap();
            let mut body = res.into_body();
            assert_eq!(body.size_hint().exact(), Some(size as u64));
            assert!(!body.is_end_stream());
            assert_eq!((&mut body).collect().await.unwrap().to_bytes(), payload);
            assert!(body.is_end_stream());
            futures_util::future::poll_fn(|cx| tx.poll_ready(cx))
                .await
                .unwrap();
            let res = tx
                .try_send(crate::Request::new(IncomingBody::empty()))
                .unwrap()
                .await
                .unwrap()
                .unwrap();
            assert_eq!(res.into_body().collect().await.unwrap().to_bytes(), "end");
            task.await.unwrap().unwrap();
        }
    }

    #[cfg(feature = "rgnix-full-body")]
    #[tokio::test(start_paused = true)]
    async fn partial_small_response_preserves_immediate_streaming() {
        use http_body_util::BodyExt;

        let io = tokio_test::io::Builder::new()
            .write(b"GET / HTTP/1.1\r\n\r\n")
            .read(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\nconnection: close\r\n\r\na")
            .wait(Duration::from_secs(60))
            .read(b"bc")
            .build();
        let (mut tx, rx) = crate::client::dispatch::channel();
        let conn = Conn::<_, bytes::Bytes, ClientTransaction>::new(Compat::new(io));
        let task = tokio::spawn(Dispatcher::new(Client::new(rx), conn));
        let start = tokio::time::Instant::now();
        let res = tx
            .try_send(crate::Request::new(IncomingBody::empty()))
            .unwrap()
            .await
            .unwrap()
            .unwrap();
        let mut body = res.into_body();
        assert_eq!(
            body.frame().await.unwrap().unwrap().into_data().unwrap(),
            "a"
        );
        assert_eq!(start.elapsed(), Duration::ZERO);
        tokio::time::advance(Duration::from_secs(60)).await;
        assert_eq!(body.collect().await.unwrap().to_bytes(), "bc");
        task.await.unwrap().unwrap();
    }

    #[test]
    fn client_read_bytes_before_writing_request() {
        let _ = pretty_env_logger::try_init();

        tokio_test::task::spawn(()).enter(|cx, _| {
            let (io, mut handle) = tokio_test::io::Builder::new().build_with_handle();

            // Block at 0 for now, but we will release this response before
            // the request is ready to write later...
            let (mut tx, rx) = crate::client::dispatch::channel();
            let conn = Conn::<_, bytes::Bytes, ClientTransaction>::new(Compat::new(io));
            let mut dispatcher = Dispatcher::new(Client::new(rx), conn);

            // First poll is needed to allow tx to send...
            assert!(Pin::new(&mut dispatcher).poll(cx).is_pending());

            // Unblock our IO, which has a response before we've sent request!
            //
            // The idle probe needs only one unsolicited byte to reject the peer.
            handle.read(b"H");

            let mut res_rx = tx
                .try_send(crate::Request::new(IncomingBody::empty()))
                .unwrap();

            tokio_test::assert_ready_ok!(Pin::new(&mut dispatcher).poll(cx));
            let err = tokio_test::assert_ready_ok!(Pin::new(&mut res_rx).poll(cx))
                .expect_err("callback should send error");

            match (err.error.is_canceled(), err.message.as_ref()) {
                (true, Some(_)) => (),
                _ => panic!("expected Canceled, got {:?}", err),
            }
        });
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn client_flushing_is_not_ready_for_next_request() {
        let _ = pretty_env_logger::try_init();

        let (io, _handle) = tokio_test::io::Builder::new()
            .write(b"POST / HTTP/1.1\r\ncontent-length: 4\r\n\r\n")
            .read(b"HTTP/1.1 200 OK\r\ncontent-length: 0\r\n\r\n")
            .wait(std::time::Duration::from_secs(2))
            .build_with_handle();

        let (mut tx, rx) = crate::client::dispatch::channel();
        let mut conn = Conn::<_, bytes::Bytes, ClientTransaction>::new(Compat::new(io));
        conn.set_write_strategy_queue();

        let dispatcher = Dispatcher::new(Client::new(rx), conn);
        let _dispatcher = tokio::spawn(async move { dispatcher.await });

        let body = {
            let (mut tx, body) = IncomingBody::new_channel(DecodedLength::new(4), false);
            tx.try_send_data("reee".into()).unwrap();
            body
        };

        let req = crate::Request::builder().method("POST").body(body).unwrap();

        let res = tx.try_send(req).unwrap().await.expect("response");
        drop(res);

        assert!(!tx.is_ready());
    }

    #[cfg(not(miri))]
    #[tokio::test]
    async fn body_empty_chunks_ignored() {
        let _ = pretty_env_logger::try_init();

        let io = tokio_test::io::Builder::new()
            // no reading or writing, just be blocked for the test...
            .wait(Duration::from_secs(5))
            .build();

        let (mut tx, rx) = crate::client::dispatch::channel();
        let conn = Conn::<_, bytes::Bytes, ClientTransaction>::new(Compat::new(io));
        let mut dispatcher = tokio_test::task::spawn(Dispatcher::new(Client::new(rx), conn));

        // First poll is needed to allow tx to send...
        assert!(dispatcher.poll().is_pending());

        let body = {
            let (mut tx, body) = IncomingBody::channel();
            tx.try_send_data("".into()).unwrap();
            body
        };

        let _res_rx = tx.try_send(crate::Request::new(body)).unwrap();

        // Ensure conn.write_body wasn't called with the empty chunk.
        // If it is, it will trigger an assertion.
        assert!(dispatcher.poll().is_pending());
    }

    #[cfg(all(feature = "server", feature = "rgnix-extensions", target_os = "linux"))]
    mod sendfile_tests {
        use super::*;
        use crate::proto::h1::ServerTransaction;
        use std::collections::VecDeque;
        use std::fs::File;
        use std::io;
        use std::os::unix::fs::FileExt;
        use std::path::PathBuf;
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Mutex};

        struct TempFileGuard {
            path: PathBuf,
            file: Arc<File>,
            bytes: Vec<u8>,
        }

        impl TempFileGuard {
            fn new(len: usize, seed: usize) -> Self {
                static NEXT_ID: AtomicUsize = AtomicUsize::new(0);
                let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
                let path = std::env::temp_dir().join(format!(
                    "hyper-sendfile-test-{}-{id}.bin",
                    std::process::id()
                ));
                let bytes: Vec<u8> = (0..len)
                    .map(|i| ((i.wrapping_mul(31).wrapping_add(seed)) & 0xff) as u8)
                    .collect();
                std::fs::write(&path, &bytes).expect("write temp file");
                let file = Arc::new(File::open(&path).expect("open temp file"));
                Self { path, file, bytes }
            }
        }

        impl Drop for TempFileGuard {
            fn drop(&mut self) {
                let _ = std::fs::remove_file(&self.path);
            }
        }

        struct SendFileMockIo {
            reads: VecDeque<Option<Vec<u8>>>,
            eof_at_end: bool,
            written: Arc<Mutex<Vec<u8>>>,
            max_sendfile_chunk: usize,
            pending_on_odd_sendfile: bool,
            sendfile_calls: usize,
        }

        impl SendFileMockIo {
            fn new(
                reads: Vec<Option<Vec<u8>>>,
                eof_at_end: bool,
                max_sendfile_chunk: usize,
                pending_on_odd_sendfile: bool,
            ) -> (Self, Arc<Mutex<Vec<u8>>>) {
                let written = Arc::new(Mutex::new(Vec::new()));
                (
                    Self {
                        reads: reads.into(),
                        eof_at_end,
                        written: Arc::clone(&written),
                        max_sendfile_chunk,
                        pending_on_odd_sendfile,
                        sendfile_calls: 0,
                    },
                    written,
                )
            }
        }

        impl Read for SendFileMockIo {
            fn poll_read(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                mut buf: crate::rt::ReadBufCursor<'_>,
            ) -> Poll<io::Result<()>> {
                let eof_at_end = self.eof_at_end;
                match self.reads.front_mut() {
                    None if eof_at_end => Poll::Ready(Ok(())),
                    None => Poll::Pending,
                    Some(None) => {
                        self.reads.pop_front();
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Some(Some(chunk)) => {
                        let to_copy = chunk.len().min(buf.remaining());
                        buf.put_slice(&chunk[..to_copy]);
                        chunk.drain(..to_copy);
                        if chunk.is_empty() {
                            self.reads.pop_front();
                        }
                        Poll::Ready(Ok(()))
                    }
                }
            }
        }

        impl Write for SendFileMockIo {
            fn poll_sendfile(
                mut self: Pin<&mut Self>,
                cx: &mut Context<'_>,
                file: &File,
                offset: u64,
                length: usize,
            ) -> Poll<io::Result<usize>> {
                self.sendfile_calls += 1;
                if self.pending_on_odd_sendfile && self.sendfile_calls % 2 == 1 {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                let n = length.min(self.max_sendfile_chunk);
                let mut tmp = vec![0u8; n];
                file.read_exact_at(&mut tmp, offset)?;
                self.written
                    .lock()
                    .expect("lock written")
                    .extend_from_slice(&tmp);
                Poll::Ready(Ok(n))
            }

            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.written
                    .lock()
                    .expect("lock written")
                    .extend_from_slice(buf);
                Poll::Ready(Ok(buf.len()))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        #[derive(Clone)]
        enum PlannedResp {
            File(Arc<File>, u64),
            Bytes(Bytes),
        }

        struct ScriptedService {
            responses: Arc<Mutex<VecDeque<PlannedResp>>>,
        }

        impl crate::service::Service<Request<IncomingBody>> for ScriptedService {
            type Response = http::Response<http_body_util::Full<Bytes>>;
            type Error = std::convert::Infallible;
            type Future = std::future::Ready<Result<Self::Response, Self::Error>>;

            fn call(&self, req: Request<IncomingBody>) -> Self::Future {
                // Intentionally drop request body immediately (like a static-file handler).
                drop(req);
                let next = self
                    .responses
                    .lock()
                    .expect("lock responses")
                    .pop_front()
                    .expect("planned response");
                let resp = match next {
                    PlannedResp::File(file, len) => {
                        let mut resp = http::Response::builder()
                            .status(http::StatusCode::OK)
                            .header(http::header::CONTENT_LENGTH, len.to_string())
                            .body(http_body_util::Full::new(Bytes::new()))
                            .expect("build sendfile response");
                        resp.extensions_mut().insert(crate::ext::SendFile {
                            file,
                            offset: 0,
                            length: len,
                        });
                        resp
                    }
                    PlannedResp::Bytes(body) => http::Response::builder()
                        .status(http::StatusCode::OK)
                        .header(http::header::CONTENT_LENGTH, body.len().to_string())
                        .body(http_body_util::Full::new(body))
                        .expect("build bytes response"),
                };
                std::future::ready(Ok(resp))
            }
        }

        fn split_two_responses(wire: &[u8]) -> (&[u8], &[u8], &[u8], &[u8]) {
            let h1_end = wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("first response header terminator");
            let h1 = &wire[..h1_end + 4];
            let h1_str = std::str::from_utf8(h1).expect("utf8 headers 1");
            let cl1: usize = h1_str
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    if k.eq_ignore_ascii_case("content-length") {
                        v.trim().parse().ok()
                    } else {
                        None
                    }
                })
                .expect("content-length 1");
            let body1_start = h1_end + 4;
            let body1_end = body1_start + cl1;
            let body1 = &wire[body1_start..body1_end];
            let rest = &wire[body1_end..];
            let h2_end = rest
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("second response header terminator");
            let h2 = &rest[..h2_end + 4];
            let body2 = &rest[h2_end + 4..];
            (h1, body1, h2, body2)
        }

        async fn run_case(
            reads: Vec<Option<Vec<u8>>>,
            planned: Vec<PlannedResp>,
            flush_pipeline: bool,
            pending_on_odd_sendfile: bool,
        ) -> Vec<u8> {
            let (io, written) = SendFileMockIo::new(reads, false, 65536, pending_on_odd_sendfile);
            let mut conn = Conn::<_, Bytes, ServerTransaction>::new(io);
            conn.disable_date_header();
            conn.set_flush_pipeline(flush_pipeline);
            let service = ScriptedService {
                responses: Arc::new(Mutex::new(planned.into())),
            };
            let dispatcher = Dispatcher::new(Server::new(service), conn);
            dispatcher.await.expect("dispatcher completes cleanly");
            let out = written.lock().expect("lock written").clone();
            out
        }

        #[tokio::test]
        async fn sendfile_pipelined_chunked_body_does_not_splice_second_response() {
            let file1 = TempFileGuard::new(300_000, 17);
            let reqs = concat!(
                "GET /file1 HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
                "0\r\n\r\n",
                "GET /small HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .as_bytes()
            .to_vec();

            let wire = run_case(
                vec![Some(reqs)],
                vec![
                    PlannedResp::File(Arc::clone(&file1.file), file1.bytes.len() as u64),
                    PlannedResp::Bytes(Bytes::from_static(b"hello")),
                ],
                false,
                false,
            )
            .await;

            let (h1, b1, h2, b2) = split_two_responses(&wire);
            assert!(h1.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert_eq!(b1, file1.bytes.as_slice());
            assert!(h2.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert_eq!(b2, b"hello");
        }

        #[tokio::test]
        async fn sendfile_pipelined_second_sendfile_does_not_overwrite_first() {
            let file1 = TempFileGuard::new(300_000, 3);
            let file2 = TempFileGuard::new(20_000, 99);
            let reqs = concat!(
                "GET /file1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\n\r\n",
                "x",
                "GET /file2 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .as_bytes()
            .to_vec();

            let wire = run_case(
                vec![Some(reqs)],
                vec![
                    PlannedResp::File(Arc::clone(&file1.file), file1.bytes.len() as u64),
                    PlannedResp::File(Arc::clone(&file2.file), file2.bytes.len() as u64),
                ],
                false,
                true,
            )
            .await;

            let (h1, b1, h2, b2) = split_two_responses(&wire);
            assert!(h1.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert_eq!(b1, file1.bytes.as_slice());
            assert!(h2.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert_eq!(b2, file2.bytes.as_slice());
        }

        #[tokio::test]
        async fn sendfile_pipelined_with_content_length_and_pipeline_flush() {
            let file1 = TempFileGuard::new(300_000, 53);
            let reqs = concat!(
                "GET /file1 HTTP/1.1\r\nHost: example.com\r\nContent-Length: 1\r\n\r\n",
                "x",
                "GET /small HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .as_bytes()
            .to_vec();

            for flush_pipeline in [false, true] {
                let wire = run_case(
                    vec![Some(reqs.clone())],
                    vec![
                        PlannedResp::File(Arc::clone(&file1.file), file1.bytes.len() as u64),
                        PlannedResp::Bytes(Bytes::from_static(b"world")),
                    ],
                    flush_pipeline,
                    true,
                )
                .await;

                let (h1, b1, h2, b2) = split_two_responses(&wire);
                assert!(h1.starts_with(b"HTTP/1.1 200 OK\r\n"));
                assert_eq!(b1, file1.bytes.as_slice());
                assert!(h2.starts_with(b"HTTP/1.1 200 OK\r\n"));
                assert_eq!(b2, b"world");
            }
        }

        #[tokio::test]
        async fn sendfile_pipeline_flush_with_zero_body_request_does_not_deadlock_or_splice() {
            let file1 = TempFileGuard::new(300_000, 71);
            let reqs = concat!(
                "GET /file1 HTTP/1.1\r\nHost: example.com\r\n\r\n",
                "GET /small HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n",
            )
            .as_bytes()
            .to_vec();

            let wire = run_case(
                vec![Some(reqs)],
                vec![
                    PlannedResp::File(Arc::clone(&file1.file), file1.bytes.len() as u64),
                    PlannedResp::Bytes(Bytes::from_static(b"after")),
                ],
                true,
                false,
            )
            .await;

            let (h1, b1, h2, b2) = split_two_responses(&wire);
            assert!(h1.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert_eq!(b1, file1.bytes.as_slice());
            assert!(h2.starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert_eq!(b2, b"after");
        }

        #[tokio::test]
        async fn sendfile_connection_close_without_shutdown_flushes_full_file() {
            let file1 = TempFileGuard::new(300_000, 123);
            let req = b"GET /file1 HTTP/1.1\r\nHost: example.com\r\nConnection: close\r\n\r\n"
                .to_vec();
            let (io, written) = SendFileMockIo::new(vec![Some(req)], true, 65536, true);
            let mut conn = Conn::<_, Bytes, ServerTransaction>::new(io);
            conn.disable_date_header();
            conn.set_allow_half_close();
            let service = ScriptedService {
                responses: Arc::new(Mutex::new(
                    vec![PlannedResp::File(
                        Arc::clone(&file1.file),
                        file1.bytes.len() as u64,
                    )]
                    .into(),
                )),
            };
            let mut dispatcher = Dispatcher::new(Server::new(service), conn);
            futures_util::future::poll_fn(|cx| dispatcher.poll_without_shutdown(cx))
                .await
                .expect("poll_without_shutdown completes cleanly");

            let wire = written.lock().expect("lock written").clone();
            let h_end = wire
                .windows(4)
                .position(|w| w == b"\r\n\r\n")
                .expect("header terminator");
            assert!(wire[..h_end + 4].starts_with(b"HTTP/1.1 200 OK\r\n"));
            assert_eq!(&wire[h_end + 4..], file1.bytes.as_slice());
        }
    }
}
