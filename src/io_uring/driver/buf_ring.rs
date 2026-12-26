use super::BUF_SIZE;
use io_uring::{Submitter, types};
use std::io;

fn mmap_anon(len: usize) -> io::Result<(*mut u8, usize)> {
    let pg = unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(4096) as usize;
    let sz = len.checked_add(pg - 1).ok_or(io::ErrorKind::InvalidInput)? & !(pg - 1);
    let p = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            sz,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if p == libc::MAP_FAILED {
        Err(io::Error::last_os_error())
    } else {
        Ok((p.cast(), sz))
    }
}

pub(super) fn recycle_buf(br: &mut Option<BufRing>, bid: u16, rec: &mut bool) {
    if let Some(b) = br.as_mut() {
        b.recycle(bid);
        *rec = true;
    }
}

/// Provided Buffer Ring owned exclusively by `RingCore` (zero `Arc` / extra `Mutex`).
pub(crate) struct BufRing {
    ring: (*mut types::BufRingEntry, usize),
    backing: (*mut u8, usize),
    entries: u16,
    pub(crate) bgid: u16,
    tail: u16,
    tail_dirty: bool,
    unreg: bool,
    #[cfg(test)]
    in_userspace: usize,
}

unsafe impl Send for BufRing {}

impl Drop for BufRing {
    fn drop(&mut self) {
        unsafe {
            libc::munmap(self.ring.0.cast(), self.ring.1);
            libc::munmap(self.backing.0.cast(), self.backing.1);
        }
    }
}

impl BufRing {
    pub(crate) fn register(sub: &Submitter<'_>, entries: u16, bgid: u16) -> io::Result<Self> {
        if !entries.is_power_of_two() || !(2..=4096).contains(&entries) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let (rp, rl) = mmap_anon(entries as usize * size_of::<types::BufRingEntry>())?;
        let (bp, bl) = mmap_anon(entries as usize * BUF_SIZE).inspect_err(|_| unsafe {
            libc::munmap(rp.cast(), rl);
        })?;
        let mut br = Self {
            ring: (rp.cast(), rl),
            backing: (bp, bl),
            entries,
            bgid,
            tail: entries,
            tail_dirty: false,
            unreg: false,
            #[cfg(test)]
            in_userspace: 0,
        };
        unsafe { sub.register_buf_ring_with_flags(rp as u64, entries, bgid, 0)? };
        for bid in 0..entries {
            br.write_entry(bid, bid);
        }
        br.publish_tail();
        Ok(br)
    }

    fn write_entry(&mut self, slot: u16, bid: u16) {
        unsafe {
            let e = &mut *self.ring.0.add((slot & (self.entries - 1)) as usize);
            e.set_addr(self.backing.0.add(bid as usize * BUF_SIZE) as u64);
            e.set_len(BUF_SIZE as u32);
            e.set_bid(bid);
        }
    }

    pub(crate) fn acquire(&mut self, bid: u16, len: usize) -> bool {
        let ok = bid < self.entries && len <= BUF_SIZE;
        #[cfg(test)]
        if ok {
            self.in_userspace += 1;
        }
        ok
    }

    pub(crate) fn slice(&self, bid: u16, off: usize, len: usize) -> &[u8] {
        unsafe {
            std::slice::from_raw_parts(self.backing.0.add(bid as usize * BUF_SIZE + off), len - off)
        }
    }

    pub(crate) fn recycle(&mut self, bid: u16) {
        if bid >= self.entries {
            return;
        }
        #[cfg(test)]
        {
            self.in_userspace = self.in_userspace.saturating_sub(1);
        }
        if !self.unreg {
            let s = self.tail;
            self.write_entry(s, bid);
            self.tail = s.wrapping_add(1);
            self.tail_dirty = true;
        }
    }

    pub(crate) fn publish_tail(&mut self) {
        if !self.unreg {
            unsafe { types::BufRingEntry::publish_tail(self.ring.0, self.tail) };
            self.tail_dirty = false;
        }
    }

    pub(crate) fn publish_tail_if_dirty(&mut self) {
        if self.tail_dirty {
            self.publish_tail();
        }
    }

    pub(crate) fn unregister(&mut self, sub: &Submitter<'_>) {
        if !std::mem::replace(&mut self.unreg, true) {
            self.tail_dirty = false;
            let _ = sub.unregister_buf_ring(self.bgid);
        }
    }

    #[cfg(test)]
    pub(crate) fn in_userspace(&self) -> usize {
        self.in_userspace
    }
}
