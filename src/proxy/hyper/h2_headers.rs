use std::{
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU8, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, ReadBuf},
    time::{Instant, Sleep},
};

pub(super) struct HeaderIo<T> {
    pub inner: T,
    preface: Option<usize>,
    disabled: bool,
    frame: [u8; 9],
    header_bytes: usize,
    remaining: usize,
    block: bool,
    completed_block: bool,
    shared_block: Option<Arc<std::sync::atomic::AtomicBool>>,
    shared_activity: Option<Arc<std::sync::atomic::AtomicU64>>,
    shared_non_header: Option<Arc<std::sync::atomic::AtomicBool>>,
    timer: Option<Pin<Box<Sleep>>>,
    started: Option<Instant>,
    timeout: Duration,
    failure: Option<Arc<AtomicU8>>,
}
impl<T> HeaderIo<T> {
    pub fn new(inner: T, timeout: Duration, failure: Option<Arc<AtomicU8>>) -> Self {
        let disabled = failure.is_none();
        Self {
            inner,
            preface: Some(0),
            disabled,
            frame: [0; 9],
            header_bytes: 0,
            remaining: 0,
            block: false,
            completed_block: false,
            shared_block: None,
            shared_activity: None,
            shared_non_header: None,
            timer: None,
            started: None,
            timeout,
            failure,
        }
    }
    pub fn with_shared_block(mut self, flag: Arc<std::sync::atomic::AtomicBool>) -> Self {
        self.shared_block = Some(flag);
        self
    }
    pub fn with_shared_activity(
        mut self,
        activity: Arc<std::sync::atomic::AtomicU64>,
        non_header: Arc<std::sync::atomic::AtomicBool>,
    ) -> Self {
        self.shared_activity = Some(activity);
        self.shared_non_header = Some(non_header);
        self
    }
    #[inline]
    pub fn is_disabled(&self) -> bool {
        self.disabled
    }
    #[inline]
    pub fn is_h2(&self) -> bool {
        !self.disabled && self.preface.is_none()
    }
    #[inline]
    pub fn in_header_block(&self) -> bool {
        !self.disabled && self.block
    }
    #[inline]
    pub fn take_completed_header_block(&mut self) -> bool {
        std::mem::replace(&mut self.completed_block, false)
    }
    fn start(&mut self) {
        if self.started.is_none() {
            self.started = Some(Instant::now());
        }
    }
    fn clear(&mut self) {
        self.started = None;
        self.timer = None;
    }
    fn check(&mut self, cx: &mut Context<'_>) -> io::Result<()> {
        // Complete frames read in one batch need no timer allocation.
        if self.timer.is_none()
            && let Some(started) = self.started
        {
            self.timer = Some(Box::pin(tokio::time::sleep_until(started + self.timeout)));
        }
        if self
            .timer
            .as_mut()
            .is_some_and(|t| t.as_mut().poll(cx).is_ready())
        {
            if let Some(failure) = &self.failure {
                failure.store(1, Ordering::Relaxed);
            }
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "HTTP/2 header block timed out",
            ));
        }
        Ok(())
    }
    fn observe(&mut self, mut bytes: &[u8]) {
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        if self.disabled {
            return;
        }
        while !bytes.is_empty() {
            if let Some(n) = self.preface {
                if bytes[0] != PREFACE[n] {
                    self.disabled = true;
                    self.clear();
                    return;
                }
                self.start();
                self.preface = (n + 1 < PREFACE.len()).then_some(n + 1);
                bytes = &bytes[1..];
                if self.preface.is_none() {
                    self.clear();
                }
                continue;
            }
            if self.header_bytes < 9 {
                self.start();
                let n = (9 - self.header_bytes).min(bytes.len());
                self.frame[self.header_bytes..self.header_bytes + n].copy_from_slice(&bytes[..n]);
                self.header_bytes += n;
                bytes = &bytes[n..];
                if self.header_bytes != 9 {
                    continue;
                }
                self.remaining = ((self.frame[0] as usize) << 16)
                    | ((self.frame[1] as usize) << 8)
                    | self.frame[2] as usize;
                if matches!(self.frame[3], 1 | 5) {
                    self.block = true;
                    if let Some(flag) = &self.shared_block {
                        flag.store(true, Ordering::Relaxed);
                    }
                    if let Some(non_hdr) = &self.shared_non_header {
                        non_hdr.store(false, Ordering::Relaxed);
                    }
                } else if !self.block
                    && let Some(non_hdr) = &self.shared_non_header
                {
                    non_hdr.store(true, Ordering::Relaxed);
                }
                if !self.block {
                    self.clear();
                }
            }
            let n = self.remaining.min(bytes.len());
            self.remaining -= n;
            bytes = &bytes[n..];
            if self.remaining == 0 {
                // CONTINUATION blocks all streams; byte trickling must not renew
                // its deadline. The HTTP/2 engine retains ownership of validation.
                if matches!(self.frame[3], 1 | 5 | 9) && self.frame[4] & 4 != 0 {
                    self.block = false;
                    self.completed_block = true;
                    if let Some(flag) = &self.shared_block {
                        flag.store(false, Ordering::Relaxed);
                    }
                    if let Some(non_hdr) = &self.shared_non_header {
                        non_hdr.store(false, Ordering::Relaxed);
                    }
                    if let Some(activity) = &self.shared_activity {
                        activity.fetch_add(1, Ordering::Release);
                    }
                    self.clear();
                }
                self.header_bytes = 0;
            }
        }
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for HeaderIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.disabled {
            // H1 detection is final; h2c installs a fresh monitor after upgrade.
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }
        self.check(cx)?;
        let before = buf.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.observe(&buf.filled()[before..]);
            self.check(cx)?;
        }
        result
    }
}
super::delegate_async_write!(HeaderIo, inner);

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, AtomicU64};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn make_h2_frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
        let len = payload.len() as u32;
        let mut out = Vec::with_capacity(9 + payload.len());
        out.extend_from_slice(&len.to_be_bytes()[1..]);
        out.push(kind);
        out.push(flags);
        out.extend_from_slice(&stream_id.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[tokio::test(start_paused = true)]
    async fn header_io_tracks_single_packet_headers_continuation_and_ping_without_starvation() {
        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        let (client, mut server) = tokio::io::duplex(4096);
        let failure = Arc::new(AtomicU8::new(0));
        let shared_block = Arc::new(AtomicBool::new(false));
        let shared_activity = Arc::new(AtomicU64::new(0));
        let shared_non_header = Arc::new(AtomicBool::new(false));
        let mut io = HeaderIo::new(client, Duration::from_millis(200), Some(failure.clone()))
            .with_shared_block(shared_block.clone())
            .with_shared_activity(shared_activity.clone(), shared_non_header.clone());

        // 1. Preface + SETTINGS + single-packet HEADERS+END_HEADERS:
        let mut wire = PREFACE.to_vec();
        wire.extend_from_slice(&make_h2_frame(4, 0, 0, &[])); // SETTINGS
        wire.extend_from_slice(&make_h2_frame(1, 4, 1, b"hdr")); // HEADERS + END_HEADERS
        server.write_all(&wire).await.unwrap();
        let mut sink = vec![0u8; wire.len()];
        io.read_exact(&mut sink).await.unwrap();
        assert!(io.is_h2());
        assert!(!io.in_header_block());
        assert!(io.take_completed_header_block());
        assert!(!shared_block.load(Ordering::Relaxed));
        assert!(!shared_non_header.load(Ordering::Relaxed));
        assert_eq!(shared_activity.load(Ordering::Acquire), 1);

        // 2. PING frame marks non_header without bumping stream_activity:
        let ping = make_h2_frame(6, 0, 0, &[0; 8]);
        server.write_all(&ping).await.unwrap();
        let mut pbuf = vec![0u8; ping.len()];
        io.read_exact(&mut pbuf).await.unwrap();
        assert!(shared_non_header.load(Ordering::Relaxed));
        assert_eq!(shared_activity.load(Ordering::Acquire), 1);

        // 3. Trickled HEADERS without END_HEADERS MUST time out at header_timeout (no starvation):
        let partial_hdr = make_h2_frame(1, 0, 3, b"part1");
        server.write_all(&partial_hdr).await.unwrap();
        let mut hbuf = vec![0u8; partial_hdr.len()];
        io.read_exact(&mut hbuf).await.unwrap();
        assert!(io.in_header_block());
        assert!(shared_block.load(Ordering::Relaxed));
        assert!(!shared_non_header.load(Ordering::Relaxed));

        // Send a 1-byte CONTINUATION without END_HEADERS after 120ms: must NOT renew deadline!
        tokio::time::advance(Duration::from_millis(120)).await;
        let cont = make_h2_frame(9, 0, 3, b"x");
        server.write_all(&cont).await.unwrap();
        let mut cbuf = vec![0u8; cont.len()];
        io.read_exact(&mut cbuf).await.unwrap();
        assert!(io.in_header_block());

        // Remaining 80ms expires the original 200ms header block timeout.
        let mut extra = [0u8; 8];
        let err = io.read(&mut extra).await.unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::TimedOut);
        assert_eq!(failure.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn prop_header_io_chunk_split_invariance() {
        use crate::prop_tests::{Rng, Shrink, cases, forall};

        #[derive(Clone, Debug)]
        struct SplitCase {
            frames: Vec<(u8, u8, usize)>,
            splits: Vec<usize>,
        }
        impl Shrink for SplitCase {
            fn shrink(&self) -> Vec<Self> {
                if self.frames.len() > 1 {
                    vec![Self {
                        frames: self.frames[..self.frames.len() / 2].to_vec(),
                        splits: self.splits.clone(),
                    }]
                } else {
                    Vec::new()
                }
            }
        }

        const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
        forall(
            "header_io_chunk_split_invariance",
            cases(256),
            |rng: &mut Rng| {
                let n = rng.range_usize(1, 8);
                let mut frames = Vec::with_capacity(n);
                let mut in_block = false;
                for _ in 0..n {
                    if in_block {
                        let end = rng.bool();
                        frames.push((9u8, if end { 4u8 } else { 0u8 }, rng.range_usize(0, 16)));
                        in_block = !end;
                    } else if rng.bool() {
                        let end = rng.bool();
                        frames.push((1u8, if end { 4u8 } else { 0u8 }, rng.range_usize(0, 16)));
                        in_block = !end;
                    } else {
                        let kind = *rng.pick(&[0u8, 4u8, 6u8, 8u8]);
                        frames.push((kind, 0u8, rng.range_usize(0, 12)));
                    }
                }
                let n_splits = rng.range_usize(1, 20);
                let splits = (0..n_splits).map(|_| rng.range_usize(1, 15)).collect();
                SplitCase { frames, splits }
            },
            |case| {
                let mut wire = PREFACE.to_vec();
                let mut expected_in_block = false;
                let mut expected_completed = 0u64;
                for &(kind, flags, len) in &case.frames {
                    wire.extend_from_slice(&make_h2_frame(kind, flags, 1, &vec![b'a'; len]));
                    if kind == 1 {
                        expected_in_block = true;
                    }
                    if matches!(kind, 1 | 9) && (flags & 4) != 0 {
                        expected_in_block = false;
                        expected_completed += 1;
                    }
                }

                let act = Arc::new(AtomicU64::new(0));
                let non_hdr = Arc::new(AtomicBool::new(false));
                let mut io = HeaderIo::new(
                    tokio::io::empty(),
                    Duration::from_secs(5),
                    Some(Arc::new(AtomicU8::new(0))),
                )
                .with_shared_activity(act.clone(), non_hdr);
                let mut pos = 0;
                let mut idx = 0;
                while pos < wire.len() {
                    let step = case.splits[idx % case.splits.len()].max(1);
                    let end = (pos + step).min(wire.len());
                    io.observe(&wire[pos..end]);
                    pos = end;
                    idx += 1;
                }
                if !io.is_h2() {
                    return Err("failed to detect H2 preface across splits".into());
                }
                if io.in_header_block() != expected_in_block {
                    return Err(format!(
                        "in_header_block={} != expected={expected_in_block}",
                        io.in_header_block()
                    ));
                }
                let got_completed = act.load(Ordering::Acquire);
                if got_completed != expected_completed {
                    return Err(format!(
                        "completed_blocks={got_completed} != expected={expected_completed}"
                    ));
                }
                Ok(())
            },
        );
    }
}
