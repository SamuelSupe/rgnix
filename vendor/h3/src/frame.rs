use std::task::{Context, Poll};

use bytes::Buf;

#[cfg(feature = "tracing")]
use tracing::trace;

use crate::error::Code;
use crate::proto::frame::SettingsError;
use crate::proto::push::InvalidPushId;
use crate::quic::{InvalidStreamId, StreamErrorIncoming};
use crate::stream::{BufRecvStream, WriteBuf};
use crate::{
    buf::BufList,
    proto::{
        frame::{self, Frame, PayloadLen},
        stream::StreamId,
    },
    quic::{BidiStream, RecvStream, SendStream},
};

#[derive(Clone, Copy, PartialEq, Eq)]
enum DataRemaining {
    None,
    Finite(usize),
    Unbounded,
}

/// Decodes Frames from the underlying QUIC stream
pub struct FrameStream<S, B> {
    pub stream: BufRecvStream<S, B>,
    // Already read data from the stream
    decoder: FrameDecoder,
    remaining_data: DataRemaining,
}

impl<S, B> FrameStream<S, B> {
    pub fn new(stream: BufRecvStream<S, B>) -> Self {
        Self::with_max_frame_size(stream, 128 * 1024)
    }

    pub fn with_max_frame_size(stream: BufRecvStream<S, B>, max_frame_size: usize) -> Self {
        Self {
            stream,
            decoder: FrameDecoder::with_max_frame_size(max_frame_size),
            remaining_data: DataRemaining::None,
        }
    }

    pub(crate) fn set_max_frame_size(&mut self, max_frame_size: usize) {
        self.decoder.max_frame_size = max_frame_size;
    }

    /// Unwraps the Framed streamer and returns the underlying stream **without** data loss for
    /// partially received/read frames.
    pub fn into_inner(self) -> BufRecvStream<S, B> {
        self.stream
    }
}

impl<S, B> FrameStream<S, B>
where
    S: RecvStream,
{
    /// Polls the stream for the next frame header
    ///
    /// When a frame header is received use `poll_data` to retrieve the frame's data.
    pub fn poll_next(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<Frame<PayloadLen>>, FrameStreamError>> {
        assert!(
            self.remaining_data == DataRemaining::None,
            "There is still data to read, please call poll_data() until it returns None."
        );

        loop {
            let end = self.try_recv(cx)?;

            return match self.decoder.decode(self.stream.buf_mut())? {
                Some(Frame::Data(PayloadLen(len))) => {
                    self.remaining_data = if len == 0 {
                        DataRemaining::None
                    } else {
                        DataRemaining::Finite(len)
                    };
                    Poll::Ready(Ok(Some(Frame::Data(PayloadLen(len)))))
                }
                frame @ Some(Frame::WebTransportStream(_)) => {
                    self.remaining_data = DataRemaining::Unbounded;
                    Poll::Ready(Ok(frame))
                }
                Some(frame) => Poll::Ready(Ok(Some(frame))),
                None => match end {
                    // Received a chunk but frame is incomplete, poll until we get `Pending`.
                    Poll::Ready(false) => continue,
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(true) => {
                        if self.stream.buf_mut().has_remaining() {
                            // Reached the end of receive stream, but there is still some data:
                            // The frame is incomplete.
                            Poll::Ready(Err(FrameStreamError::UnexpectedEnd))
                        } else {
                            Poll::Ready(Ok(None))
                        }
                    }
                },
            };
        }
    }

    /// Retrieves the next piece of data in an incoming data packet or webtransport stream
    ///
    ///
    /// WebTransport bidirectional payload has no finite length and is processed until the end of the stream.
    pub fn poll_data(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<impl Buf>, FrameStreamError>> {
        let take_limit = match self.remaining_data {
            DataRemaining::None => return Poll::Ready(Ok(None)),
            DataRemaining::Finite(rem) => rem,
            DataRemaining::Unbounded => usize::MAX,
        };

        let end = match self.try_recv(cx) {
            Poll::Ready(Ok(end)) => end,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => false,
        };
        let data = self.stream.buf_mut().take_chunk(take_limit);

        match (data, end, self.remaining_data) {
            (None, true, DataRemaining::Unbounded) => {
                self.remaining_data = DataRemaining::None;
                Poll::Ready(Ok(None))
            }
            (None, true, DataRemaining::Finite(_)) => {
                // RFC 9114 §7.1: stream FIN arrived before all declared DATA frame bytes.
                self.remaining_data = DataRemaining::None;
                Poll::Ready(Err(FrameStreamError::UnexpectedEnd))
            }
            (None, true, DataRemaining::None) => Poll::Ready(Ok(None)),
            (None, false, _) => Poll::Pending,
            (Some(d), true, DataRemaining::Finite(rem))
                if d.remaining() < rem && !self.stream.buf_mut().has_remaining() =>
            {
                self.remaining_data = DataRemaining::None;
                Poll::Ready(Err(FrameStreamError::UnexpectedEnd))
            }
            (Some(d), _, DataRemaining::Finite(rem)) => {
                let left = rem - d.remaining();
                self.remaining_data = if left == 0 {
                    DataRemaining::None
                } else {
                    DataRemaining::Finite(left)
                };
                Poll::Ready(Ok(Some(d)))
            }
            (Some(d), _, DataRemaining::Unbounded) => Poll::Ready(Ok(Some(d))),
            (Some(_), _, DataRemaining::None) => unreachable!(),
        }
    }

    /// Stops the underlying stream with the provided error code
    pub fn stop_sending(&mut self, error_code: Code) {
        self.stream.stop_sending(error_code.into());
    }

    pub(crate) fn has_data(&self) -> bool {
        self.remaining_data != DataRemaining::None
    }

    pub(crate) fn is_eos(&self) -> bool {
        self.stream.is_eos() && !self.stream.buf().has_remaining()
    }

    fn try_recv(&mut self, cx: &mut Context<'_>) -> Poll<Result<bool, FrameStreamError>> {
        if self.stream.is_eos() {
            return Poll::Ready(Ok(true));
        }
        match self.stream.poll_read(cx) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(FrameStreamError::Quic(e))),
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(eos)) => Poll::Ready(Ok(eos)),
        }
    }

    pub fn id(&self) -> StreamId {
        self.stream.recv_id()
    }
}

impl<T, B> SendStream<B> for FrameStream<T, B>
where
    T: SendStream<B>,
    B: Buf,
{
    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.stream.poll_ready(cx)
    }

    fn send_data<D: Into<WriteBuf<B>>>(&mut self, data: D) -> Result<(), StreamErrorIncoming> {
        self.stream.send_data(data)
    }

    fn poll_finish(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), StreamErrorIncoming>> {
        self.stream.poll_finish(cx)
    }

    fn reset(&mut self, reset_code: u64) {
        self.stream.reset(reset_code)
    }

    fn send_id(&self) -> StreamId {
        self.stream.send_id()
    }
}

impl<S, B> FrameStream<S, B>
where
    S: BidiStream<B>,
    B: Buf,
{
    pub(crate) fn split(self) -> (FrameStream<S::SendStream, B>, FrameStream<S::RecvStream, B>) {
        let (send, recv) = self.stream.split();
        (
            FrameStream {
                stream: send,
                decoder: FrameDecoder::default(),
                remaining_data: DataRemaining::None,
            },
            FrameStream {
                stream: recv,
                decoder: self.decoder,
                remaining_data: self.remaining_data,
            },
        )
    }
}

pub struct FrameDecoder {
    expected: Option<usize>,
    max_frame_size: usize,
    consecutive_unknown_frames: usize,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self::with_max_frame_size(128 * 1024)
    }
}

impl FrameDecoder {
    fn with_max_frame_size(max_frame_size: usize) -> Self {
        Self {
            expected: None,
            max_frame_size,
            consecutive_unknown_frames: 0,
        }
    }

    fn decode<B: Buf>(
        &mut self,
        src: &mut BufList<B>,
    ) -> Result<Option<Frame<PayloadLen>>, FrameStreamError> {
        // Decode in a loop since we ignore unknown frames, and there may be
        // other frames already in our BufList.
        loop {
            if !src.has_remaining() {
                return Ok(None);
            }

            if let Some(min) = self.expected {
                if src.remaining() < min {
                    return Ok(None);
                }
            }

            let (pos, decoded) = {
                let mut cur = src.cursor();
                let decoded = Frame::decode_bounded(&mut cur, self.max_frame_size);
                (cur.position(), decoded)
            };

            match decoded {
                Err(frame::FrameError::UnknownFrame(_ty)) => {
                    //= https://www.rfc-editor.org/rfc/rfc9114#section-7.2.8
                    //# Endpoints MUST
                    //# NOT consider these frames to have any meaning upon receipt.
                    #[cfg(feature = "tracing")]
                    trace!("ignore unknown frame type {:#x}", _ty);

                    self.consecutive_unknown_frames += 1;
                    if self.consecutive_unknown_frames > 64 {
                        return Err(FrameStreamError::Proto(FrameProtocolError::Malformed));
                    }
                    src.advance(pos);
                    self.expected = None;
                    continue;
                }
                Err(frame::FrameError::Incomplete(min)) => {
                    self.expected = Some(min);
                    return Ok(None);
                }
                Ok(frame) => {
                    self.consecutive_unknown_frames = 0;
                    src.advance(pos);
                    self.expected = None;
                    return Ok(Some(frame));
                }
                // -------------- Map the error Values --------------
                Err(frame::FrameError::InvalidStreamId(e)) => {
                    return Err(FrameStreamError::Proto(
                        FrameProtocolError::InvalidStreamId(e),
                    ));
                }
                Err(frame::FrameError::InvalidPushId(e)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::InvalidPushId(
                        e,
                    )));
                }
                Err(frame::FrameError::Settings(e)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::Settings(e)));
                }
                Err(frame::FrameError::UnsupportedFrame(ty)) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::ForbiddenFrame(
                        ty,
                    )));
                }
                Err(frame::FrameError::InvalidFrameValue) => {
                    return Err(FrameStreamError::Proto(
                        FrameProtocolError::InvalidFrameValue,
                    ));
                }
                Err(frame::FrameError::Malformed) => {
                    return Err(FrameStreamError::Proto(FrameProtocolError::Malformed));
                }
            }
        }
    }
}

#[derive(Debug)]
/// Errors that can occur while decoding frames
pub enum FrameStreamError {
    Proto(FrameProtocolError),
    Quic(StreamErrorIncoming),
    UnexpectedEnd,
}

#[derive(Debug, PartialEq)]
/// Protocol specific errors that can occur while decoding frames in a stream
pub enum FrameProtocolError {
    Malformed,
    ForbiddenFrame(u64), // Known (http2) frames that should generate an error
    InvalidFrameValue,
    Settings(SettingsError),
    InvalidStreamId(InvalidStreamId),
    InvalidPushId(InvalidPushId),
}

#[cfg(test)]
mod tests {
    use super::*;

    use assert_matches::assert_matches;
    use bytes::{BufMut, Bytes, BytesMut};
    use futures_util::future::poll_fn;
    use std::collections::VecDeque;

    use crate::proto::{coding::Encode, frame::FrameType, varint::VarInt};

    // Decoder

    #[test]
    fn one_frame() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers(&b"salut"[..]).encode_with_payload(&mut buf);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf), Ok(Some(Frame::Headers(_))));
    }

    #[test]
    fn incomplete_frame() {
        let frame = Frame::headers(&b"salut"[..]);

        let mut buf = BytesMut::with_capacity(16);
        frame.encode(&mut buf);
        buf.truncate(buf.len() - 1);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf), Ok(None));
    }

    #[test]
    fn header_spread_multiple_buf() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers(&b"salut"[..]).encode_with_payload(&mut buf);
        let mut buf_list = BufList::new();
        // Cut buffer between type and length
        buf_list.push(&buf[..1]);
        buf_list.push(&buf[1..]);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf_list), Ok(Some(Frame::Headers(_))));
    }

    #[test]
    fn varint_spread_multiple_buf() {
        let mut buf = BytesMut::with_capacity(16);
        Frame::headers("salut".repeat(1024)).encode_with_payload(&mut buf);

        let mut buf_list = BufList::new();
        // Cut buffer in the middle of length's varint
        buf_list.push(&buf[..2]);
        buf_list.push(&buf[2..]);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf_list), Ok(Some(Frame::Headers(_))));
    }

    #[test]
    fn two_frames_then_incomplete() {
        let mut buf = BytesMut::with_capacity(64);
        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        Frame::Data(&b"body"[..]).encode_with_payload(&mut buf);
        Frame::headers(&b"trailer"[..]).encode_with_payload(&mut buf);

        buf.truncate(buf.len() - 1);
        let mut buf = BufList::from(buf);

        let mut decoder = FrameDecoder::default();
        assert_matches!(decoder.decode(&mut buf), Ok(Some(Frame::Headers(_))));
        assert_matches!(
            decoder.decode(&mut buf),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_matches!(decoder.decode(&mut buf), Ok(None));
    }

    // FrameStream

    macro_rules! assert_poll_matches {
        ($poll_fn:expr, $match:pat) => {
            assert_matches!(
                poll_fn($poll_fn).await,
                $match
            );
        };
        ($poll_fn:expr, $match:pat if $cond:expr ) => {
            assert_matches!(
                poll_fn($poll_fn).await,
                $match if $cond
            );
        }
    }

    #[tokio::test]
    async fn poll_full_request() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        Frame::Data(&b"body"[..]).encode_with_payload(&mut buf);
        Frame::headers(&b"trailer"[..]).encode_with_payload(&mut buf);
        recv.chunk(buf.freeze());

        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(|cx| stream.poll_next(cx), Ok(Some(Frame::Headers(_))));
        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 4
        );
        assert_poll_matches!(|cx| stream.poll_next(cx), Ok(Some(Frame::Headers(_))));
    }

    #[tokio::test]
    async fn poll_next_incomplete_frame() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        Frame::headers(&b"header"[..]).encode_with_payload(&mut buf);
        let mut buf = buf.freeze();
        recv.chunk(buf.split_to(buf.len() - 1));
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    #[tokio::test]
    #[should_panic(
        expected = "There is still data to read, please call poll_data() until it returns None"
    )]
    async fn poll_next_reamining_data() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        // There is still data to consume, poll_next should panic
        let _ = poll_fn(|cx| stream.poll_next(cx)).await;
    }

    #[tokio::test]
    async fn poll_data_split() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        // Body is split into two bufs
        Frame::Data(Bytes::from("body")).encode_with_payload(&mut buf);

        let mut buf = buf.freeze();
        recv.chunk(buf.split_to(buf.len() - 2));
        recv.chunk(buf);
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        // We get the total size of data about to be received
        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        // Then we get parts of body, chunked as they arrived
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 2
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if b.remaining() == 2
        );
    }

    #[tokio::test]
    async fn poll_data_unexpected_end() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        // Truncated body
        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        buf.put_slice(&b"b"[..]);
        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Err(FrameStreamError::UnexpectedEnd)
        );
    }

    #[tokio::test]
    async fn poll_data_ignores_unknown_frames() {
        use crate::proto::varint::BufMutExt as _;

        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        // grease a lil
        crate::proto::frame::FrameType::grease().encode(&mut buf);
        buf.write_var(0);

        // grease with some data
        crate::proto::frame::FrameType::grease().encode(&mut buf);
        buf.write_var(6);
        buf.put_slice(b"grease");

        // Body
        Frame::Data(Bytes::from("body")).encode_with_payload(&mut buf);

        recv.chunk(buf.freeze());
        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );
        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"body"
        );
    }

    #[tokio::test]
    async fn poll_data_eos_but_buffered_data() {
        let mut recv = FakeRecv::default();
        let mut buf = BytesMut::with_capacity(64);

        FrameType::DATA.encode(&mut buf);
        VarInt::from(4u32).encode(&mut buf);
        buf.put_slice(&b"bo"[..]);
        recv.chunk(buf.clone().freeze());

        let mut stream: FrameStream<_, ()> = FrameStream::new(BufRecvStream::new(recv));

        assert_poll_matches!(
            |cx| stream.poll_next(cx),
            Ok(Some(Frame::Data(PayloadLen(4))))
        );

        buf.truncate(0);
        buf.put_slice(&b"dy"[..]);
        stream.stream.buf_mut().push_bytes(&mut buf.freeze());

        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"bo"
        );

        assert_poll_matches!(
            |cx| to_bytes(stream.poll_data(cx)),
            Ok(Some(b)) if &*b == b"dy"
        );
    }

    // Helpers

    #[derive(Default)]
    struct FakeRecv {
        chunks: VecDeque<Bytes>,
    }

    impl FakeRecv {
        fn chunk(&mut self, buf: Bytes) -> &mut Self {
            self.chunks.push_back(buf);
            self
        }
    }

    impl RecvStream for FakeRecv {
        type Buf = Bytes;

        fn poll_data(
            &mut self,
            _: &mut Context<'_>,
        ) -> Poll<Result<Option<Self::Buf>, StreamErrorIncoming>> {
            Poll::Ready(Ok(self.chunks.pop_front()))
        }

        fn stop_sending(&mut self, _: u64) {
            unimplemented!()
        }

        fn recv_id(&self) -> StreamId {
            unimplemented!()
        }
    }

    fn to_bytes(
        x: Poll<Result<Option<impl Buf>, FrameStreamError>>,
    ) -> Poll<Result<Option<Bytes>, FrameStreamError>> {
        x.map(|b| b.map(|b| b.map(|mut b| b.copy_to_bytes(b.remaining()))))
    }

    #[test]
    fn priority_update_and_interleaved_grease_do_not_kill_connection() {
        use crate::proto::varint::BufMutExt as _;

        let mut buf = BytesMut::new();
        // 200 consecutive RFC 9218 PRIORITY_UPDATE frames (would previously die at 65)
        for i in 0..200u32 {
            FrameType::PRIORITY_UPDATE_REQUEST.encode(&mut buf);
            let mut payload = BytesMut::new();
            VarInt::from_u32(i * 4).encode(&mut payload);
            payload.put_slice(b"u=1");
            buf.write_var(payload.len() as u64);
            buf.put_slice(&payload);
        }
        // 100 interleaved (GREASE, DATA) pairs (consecutive unknown count resets on DATA)
        for _ in 0..100 {
            FrameType::grease().encode(&mut buf);
            buf.write_var(0);
            Frame::Data(Bytes::from_static(b"")).encode(&mut buf);
        }

        let mut buf = BufList::from(buf);
        let mut decoder = FrameDecoder::default();
        for i in 0..200u32 {
            assert_matches!(
                decoder.decode(&mut buf),
                Ok(Some(Frame::PriorityUpdate { push: false, id })) if id == VarInt::from_u32(i * 4)
            );
        }
        for _ in 0..100 {
            assert_matches!(decoder.decode(&mut buf), Ok(Some(Frame::Data(PayloadLen(0)))));
        }
        assert_matches!(decoder.decode(&mut buf), Ok(None));
    }

    #[test]
    fn excessive_consecutive_unknown_frames_still_rejected() {
        use crate::proto::varint::BufMutExt as _;

        let mut buf = BytesMut::new();
        for _ in 0..65 {
            FrameType::grease().encode(&mut buf);
            buf.write_var(0);
        }
        let mut buf = BufList::from(buf);
        let mut decoder = FrameDecoder::default();
        assert_matches!(
            decoder.decode(&mut buf),
            Err(FrameStreamError::Proto(FrameProtocolError::Malformed))
        );
    }

    #[test]
    fn complete_malformed_control_frames_never_stall_decoder() {
        // Regression for Z3 CE-PROXY-8: complete frames whose declared payload is too short
        // to decode their inner varint (empty or truncated varint) MUST return Malformed
        // immediately rather than Incomplete (which previously wedged FrameDecoder forever).
        let cases: &[(&str, &[u8])] = &[
            ("empty GOAWAY", &[0x07, 0x00]),
            ("truncated varint GOAWAY", &[0x07, 0x01, 0x40]),
            ("empty CANCEL_PUSH", &[0x03, 0x00]),
            ("truncated varint CANCEL_PUSH", &[0x03, 0x01, 0x80]),
            ("empty MAX_PUSH_ID", &[0x0d, 0x00]),
            ("truncated varint MAX_PUSH_ID", &[0x0d, 0x01, 0x40]),
            ("empty PUSH_PROMISE", &[0x05, 0x00]),
            ("truncated varint PUSH_PROMISE", &[0x05, 0x01, 0x40]),
            ("empty PRIORITY_UPDATE", &[0x80, 0x0f, 0x07, 0x00, 0x00]),
        ];
        for (name, wire) in cases {
            let mut buf = BufList::from(Bytes::copy_from_slice(wire));
            let mut decoder = FrameDecoder::default();
            assert_matches!(
                decoder.decode(&mut buf),
                Err(FrameStreamError::Proto(FrameProtocolError::Malformed)),
                "case `{name}` must fail with Malformed, never Incomplete/None"
            );
            // Even when followed by another valid frame, decoder must fail immediately.
            let mut combined = BytesMut::from(*wire);
            Frame::Data(Bytes::from_static(b"hi")).encode_with_payload(&mut combined);
            let mut buf2 = BufList::from(combined);
            let mut decoder2 = FrameDecoder::default();
            assert_matches!(
                decoder2.decode(&mut buf2),
                Err(FrameStreamError::Proto(FrameProtocolError::Malformed)),
                "case `{name}` with trailing frame must not wedge decoder"
            );
        }
    }

    #[test]
    fn decoder_chunk_split_invariance_across_frame_types() {
        use crate::proto::varint::BufMutExt as _;
        let mut wire = BytesMut::new();
        Frame::<Bytes>::Settings(crate::proto::frame::Settings::default()).encode(&mut wire);
        // 4-byte PRIORITY_UPDATE_REQUEST frame type (tests multi-byte header_len in Incomplete).
        FrameType::PRIORITY_UPDATE_REQUEST.encode(&mut wire);
        wire.write_var(4);
        wire.put_slice(&[0x04, b'u', b'=', b'2']);
        Frame::headers(&b"header-block"[..]).encode_with_payload(&mut wire);
        Frame::<Bytes>::Goaway(VarInt::from_u32(8)).encode(&mut wire);
        let raw = wire.freeze();

        // Feed byte-by-byte and at every 2-byte split: decoded sequence must be identical.
        for chunk_size in [1usize, 2, 3, 5, raw.len()] {
            let mut buf = BufList::new();
            let mut decoder = FrameDecoder::default();
            let mut decoded_kinds = Vec::new();
            for chunk in raw.chunks(chunk_size) {
                buf.push(Bytes::copy_from_slice(chunk));
                while let Some(frame) = decoder.decode(&mut buf).unwrap() {
                    let kind = match frame {
                        Frame::Settings(_) => "settings",
                        Frame::PriorityUpdate { .. } => "priority",
                        Frame::Headers(_) => "headers",
                        Frame::Goaway(_) => "goaway",
                        _ => "other",
                    };
                    decoded_kinds.push(kind);
                }
            }
            assert!(!buf.has_remaining(), "chunk_size={chunk_size}");
            assert_eq!(
                decoded_kinds,
                vec!["settings", "priority", "headers", "goaway"],
                "chunk_size={chunk_size}"
            );
        }
    }
}
