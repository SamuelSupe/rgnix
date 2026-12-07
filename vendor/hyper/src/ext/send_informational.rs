use atomic_waker::AtomicWaker;
use http::Response;
use std::{
    collections::VecDeque,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    task::{Context, Poll},
};

const SEQ_SHIFT: u32 = 32;
const SENDERS_MASK: u64 = 0xffff_ffff;

/// Per-request sender installed in server request extensions. Only 102 and 103
/// are accepted; 100 Continue belongs to the decoder and 101 to upgrade handling.
/// A full queue, closed request, or headers over 64 KiB rejects the response.
#[derive(Debug)]
pub struct SendInformational {
    state: Arc<State>,
    seq: u64,
    counted: bool,
    #[cfg(feature = "client")]
    pub(super) forward: Option<fn(&mut Response<()>)>,
}

#[derive(Debug)]
struct State {
    responses: Mutex<VecDeque<Response<()>>>,
    /// Upper 32 bits: active request sequence (`0` when closed). Lower 32 bits:
    /// active counted sender count for that sequence.
    active: AtomicU64,
    queued: AtomicBool,
    has_waker: AtomicBool,
    waker: AtomicWaker,
}

#[derive(Debug)]
/// A bounded stream of interim responses. Dropping it closes all associated senders.
pub struct Receiver {
    state: Arc<State>,
    next_seq: u32,
}

#[inline]
fn pack(seq: u64, senders: u64) -> u64 {
    (seq << SEQ_SHIFT) | (senders & SENDERS_MASK)
}

impl Clone for SendInformational {
    fn clone(&self) -> Self {
        let mut counted = false;
        if self.seq != 0 {
            let mut cur = self.state.active.load(Ordering::Acquire);
            while (cur >> SEQ_SHIFT) == self.seq {
                let senders = cur & SENDERS_MASK;
                let Some(next_senders) = senders.checked_add(1).filter(|&s| s <= SENDERS_MASK)
                else {
                    break;
                };
                match self.state.active.compare_exchange_weak(
                    cur,
                    pack(self.seq, next_senders),
                    Ordering::AcqRel,
                    Ordering::Acquire,
                ) {
                    Ok(_) => {
                        counted = true;
                        break;
                    }
                    Err(actual) => cur = actual,
                }
            }
        }
        Self {
            state: self.state.clone(),
            seq: self.seq,
            counted,
            #[cfg(feature = "client")]
            forward: self.forward,
        }
    }
}

impl SendInformational {
    pub(crate) fn reuse_extensions(&self, _extensions: &mut http::Extensions) {}

    /// Create an inline-dispatched sender bound to the active connection sequence.
    #[cfg(feature = "client")]
    #[inline]
    pub fn current_inline(&self, filter: fn(&mut Response<()>)) -> Option<Self> {
        let seq = self.state.active.load(Ordering::Acquire) >> SEQ_SHIFT;
        if seq == 0 {
            return None;
        }
        Some(Self {
            state: self.state.clone(),
            seq,
            counted: false,
            forward: Some(filter),
        })
    }

    /// Create an async-tracked sender bound to the active connection sequence.
    #[inline]
    pub fn current_async(&self) -> Option<Self> {
        let mut cur = self.state.active.load(Ordering::Acquire);
        loop {
            let seq = cur >> SEQ_SHIFT;
            if seq == 0 {
                return None;
            }
            let senders = cur & SENDERS_MASK;
            let next_senders = senders.checked_add(1).filter(|&s| s <= SENDERS_MASK)?;
            match self.state.active.compare_exchange_weak(
                cur,
                pack(seq, next_senders),
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    return Some(Self {
                        state: self.state.clone(),
                        seq,
                        counted: true,
                        #[cfg(feature = "client")]
                        forward: None,
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }

    /// Forward upstream HTTP/1 informational responses through this sender.
    /// Leave the sender in the upstream request extensions. The filter runs
    /// before the existing status, size, queue and request-lifetime checks.
    #[cfg(feature = "client")]
    pub fn forward(&mut self, filter: fn(&mut Response<()>)) {
        self.forward = Some(filter);
    }

    /// Create a queue for a transport adapter. Drain it before sending the final
    /// response; it closes when the last sender is dropped or the receiver is dropped.
    pub fn channel() -> (Self, Receiver) {
        channel()
    }

    /// Create a connection-scoped template sender and receiver pair. Each HTTP/1
    /// request activates a fresh sequence number without per-request heap or
    /// `Extensions` allocations.
    pub fn connection_channel() -> (Self, Receiver) {
        let state = Arc::new(State {
            responses: Mutex::new(VecDeque::new()),
            active: AtomicU64::new(0),
            queued: AtomicBool::new(false),
            has_waker: AtomicBool::new(false),
            waker: AtomicWaker::new(),
        });
        (
            Self {
                state: state.clone(),
                seq: 0,
                counted: false,
                #[cfg(feature = "client")]
                forward: None,
            },
            Receiver { state, next_seq: 0 },
        )
    }
    /// Queue an interim response without completing the request or running final hooks.
    pub fn try_send(&self, mut response: Response<()>) -> Result<(), Response<()>> {
        if !matches!(response.status().as_u16(), 102 | 103)
            || response
                .headers()
                .iter()
                .map(|(k, v)| k.as_str().len() + v.len() + 4)
                .sum::<usize>()
                > 65536
        {
            return Err(response);
        }
        for name in [
            "connection",
            "content-length",
            "transfer-encoding",
            "upgrade",
            "trailer",
        ] {
            response.headers_mut().remove(name);
        }
        let mut responses = self
            .state
            .responses
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if self.seq == 0
            || (self.state.active.load(Ordering::Acquire) >> SEQ_SHIFT) != self.seq
            || responses.len() == 4
        {
            return Err(response);
        }
        responses.push_back(response);
        self.state.queued.store(true, Ordering::Release);
        drop(responses);
        if self.state.has_waker.load(Ordering::Acquire) {
            self.state.waker.wake();
        }
        Ok(())
    }
}

impl Drop for SendInformational {
    fn drop(&mut self) {
        if !self.counted || self.seq == 0 {
            return;
        }
        let mut cur = self.state.active.load(Ordering::Acquire);
        while (cur >> SEQ_SHIFT) == self.seq {
            let senders = cur & SENDERS_MASK;
            if senders == 0 {
                break;
            }
            let next = pack(self.seq, senders - 1);
            match self.state.active.compare_exchange_weak(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    if senders == 1 && self.state.has_waker.load(Ordering::Acquire) {
                        self.state.waker.wake();
                    }
                    break;
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Receiver {
    pub(crate) fn begin_request(&mut self) -> SendInformational {
        self.activate(1);
        let seq = u64::from(self.next_seq);
        SendInformational {
            state: self.state.clone(),
            seq,
            counted: true,
            #[cfg(feature = "client")]
            forward: None,
        }
    }

    pub(crate) fn begin_external_request(&mut self) {
        self.activate(0);
    }

    #[inline]
    fn activate(&mut self, initial_senders: u64) {
        self.next_seq = self.next_seq.wrapping_add(1);
        if self.next_seq == 0 {
            self.next_seq = 1;
        }
        let seq = u64::from(self.next_seq);
        let prev = self.state.active.load(Ordering::Acquire);
        if self.state.queued.load(Ordering::Relaxed) || (prev & SENDERS_MASK) != 0 {
            let mut responses = self
                .state
                .responses
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            responses.clear();
            self.state.queued.store(false, Ordering::Release);
            // Activation under the queue lock excludes racing old hints.
            self.state
                .active
                .store(pack(seq, initial_senders), Ordering::Release);
        } else {
            self.state
                .active
                .store(pack(seq, initial_senders), Ordering::Release);
        }
        if self.state.has_waker.swap(false, Ordering::Relaxed) {
            drop(self.state.waker.take());
        }
    }

    pub(crate) fn end_request(&mut self) {
        self.state.active.store(0, Ordering::Release);
        if self.state.has_waker.swap(false, Ordering::Relaxed) {
            drop(self.state.waker.take());
        }
    }

    #[inline]
    pub(crate) fn has_queued(&self) -> bool {
        self.state.queued.load(Ordering::Acquire)
    }

    #[inline]
    pub(crate) fn needs_waker(&self) -> bool {
        (self.state.active.load(Ordering::Acquire) & SENDERS_MASK) > 0
    }

    /// Poll the next interim response, or `None` after the last sender closes.
    pub fn poll_recv(&mut self, cx: &mut Context<'_>) -> Poll<Option<Response<()>>> {
        let active = self.state.active.load(Ordering::Acquire);
        if (active >> SEQ_SHIFT) == 0 {
            return Poll::Ready(None);
        }
        if !self.state.queued.load(Ordering::Acquire) {
            if (active & SENDERS_MASK) == 0 && !self.state.queued.load(Ordering::Acquire) {
                return Poll::Ready(None);
            }
            self.state.has_waker.store(true, Ordering::Release);
            self.state.waker.register(cx.waker());
            // Read closure before rechecking the queue: the last sender may
            // have queued a hint immediately before dropping. Empty polls need
            // no lock, but neither queued hints nor wakeups may be lost.
            let closed = (self.state.active.load(Ordering::Acquire) & SENDERS_MASK) == 0;
            if !self.state.queued.load(Ordering::Acquire) {
                return if closed {
                    Poll::Ready(None)
                } else {
                    Poll::Pending
                };
            }
        }
        let mut responses = self
            .state
            .responses
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let response = responses.pop_front();
        self.state
            .queued
            .store(!responses.is_empty(), Ordering::Release);
        Poll::Ready(response)
    }
}

impl Drop for Receiver {
    fn drop(&mut self) {
        self.end_request();
        if self.state.queued.load(Ordering::Relaxed) {
            self.state
                .responses
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .clear();
        }
    }
}

pub(crate) fn channel() -> (SendInformational, Receiver) {
    // Tokio mpsc reserves a block of Response slots even when no hints are sent.
    // Most requests send none, so allocate queue storage only for actual hints.
    let state = Arc::new(State {
        responses: Mutex::new(VecDeque::new()),
        active: AtomicU64::new(pack(1, 1)),
        queued: AtomicBool::new(false),
        has_waker: AtomicBool::new(false),
        waker: AtomicWaker::new(),
    });
    (
        SendInformational {
            state: state.clone(),
            seq: 1,
            counted: true,
            #[cfg(feature = "client")]
            forward: None,
        },
        Receiver { state, next_seq: 1 },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{future::poll_fn, time::Duration};

    #[tokio::test]
    async fn bounded_hints_and_closed_senders_wake_receiver() {
        let (sender, mut receiver) = channel();
        let hint = || Response::builder().status(103).body(()).unwrap();
        for _ in 0..4 {
            sender.try_send(hint()).unwrap();
        }
        assert!(sender.try_send(hint()).is_err());
        assert_eq!(
            poll_fn(|cx| receiver.poll_recv(cx)).await.unwrap().status(),
            103
        );
        sender.try_send(hint()).unwrap();
        receiver.end_request();
        assert!(sender.try_send(hint()).is_err());
        let current = receiver.begin_request();
        assert!(sender.try_send(hint()).is_err());
        drop(sender);
        current.try_send(hint()).unwrap();
        assert_eq!(
            poll_fn(|cx| receiver.poll_recv(cx)).await.unwrap().status(),
            103
        );
        drop(current);
        receiver.end_request();
        let current = receiver.begin_request();
        current
            .try_send(Response::builder().status(102).body(()).unwrap())
            .unwrap();
        assert_eq!(
            poll_fn(|cx| receiver.poll_recv(cx)).await.unwrap().status(),
            102
        );
        drop(receiver);
        assert!(current.try_send(hint()).is_err());

        let (sender, mut receiver) = channel();
        let another = sender.clone();
        let waiting = tokio::spawn(async move { poll_fn(|cx| receiver.poll_recv(cx)).await });
        tokio::task::yield_now().await;
        drop(sender);
        assert!(!waiting.is_finished());
        drop(another);
        assert!(tokio::time::timeout(Duration::from_secs(1), waiting)
            .await
            .unwrap()
            .unwrap()
            .is_none());

        let (sender, mut receiver) = channel();
        let waiting = tokio::spawn(async move { poll_fn(|cx| receiver.poll_recv(cx)).await });
        tokio::task::yield_now().await;
        sender.try_send(hint()).unwrap();
        drop(sender);
        assert_eq!(
            tokio::time::timeout(Duration::from_secs(1), waiting)
                .await
                .unwrap()
                .unwrap()
                .unwrap()
                .status(),
            103
        );
    }
}
