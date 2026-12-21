//! BPF device bound to the peer `feth`: one non-blocking fd for both directions.
//!
//! RX: the kernel delivers whatever the user-facing interface transmits as *input* on the
//! peer (if_fake.c `feth_output_common` taps `bpf_tap_in` on the peer), so BPF sees every
//! frame macOS sends, with no promiscuous mode needed. `BIOCSSEESENT=0` hides our own
//! injected frames. One `read()` returns a buffer of `bpf_hdr`-prefixed records; we walk it
//! in place and hand out slices, so the RX path does not allocate.
//!
//! TX: `write()` of a full Ethernet frame with `BIOCSHDRCMPLT=1` goes through
//! `dlil_output(.., DLIL_OUTPUT_FLAGS_RAW)` on the peer, which feth hands to the user-facing
//! interface as received traffic. bpfwrite limits a frame to `if_mtu + 18` bytes of
//! payload-after-header, fine for Wi-Fi's 1500 (ZeroTier needed AF_NDRV only for its 2800 MTU).

use std::fs::OpenOptions;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crate::sys::{self, IfReq};
use crate::{Error, Result};

/// Largest buffer the kernel allows by default (`debug.bpf_maxbufsize` = 512 KiB);
/// BIOCSBLEN clamps larger requests and we read back the real size.
pub const WANT_BUFSIZE: u32 = 512 * 1024;

/// Iterator over the packets in one BPF read buffer.
pub struct BpfFrames<'a> {
    buf: &'a [u8],
    off: usize,
}

impl<'a> BpfFrames<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, off: 0 }
    }
    /// Offset of the next record (for resumable iteration).
    pub fn offset(&self) -> usize {
        self.off
    }
}

/// Parses the record at `off`; returns (frame range, offset of next record).
/// Stops (None) on a truncated or malformed record rather than reading out of bounds.
pub fn next_record(buf: &[u8], off: usize) -> Option<(std::ops::Range<usize>, usize)> {
    let hdr = buf.get(off..off.checked_add(sys::BH_MIN)?)?;
    let caplen = u32::from_ne_bytes(hdr[sys::BH_CAPLEN_OFF..sys::BH_CAPLEN_OFF + 4].try_into().unwrap()) as usize;
    let hdrlen = u16::from_ne_bytes(hdr[sys::BH_HDRLEN_OFF..sys::BH_HDRLEN_OFF + 2].try_into().unwrap()) as usize;
    if hdrlen < sys::BH_MIN {
        return None;
    }
    let start = off + hdrlen;
    let end = start.checked_add(caplen)?;
    if end > buf.len() {
        return None;
    }
    let next = off + sys::bpf_wordalign(hdrlen + caplen);
    Some((start..end, next))
}

/// Capture time of the record starting at `hdr[0]` (`bh_tstamp`, a timeval32).
pub fn record_tstamp(hdr: &[u8]) -> SystemTime {
    let sec = u32::from_ne_bytes(hdr[0..4].try_into().unwrap()) as u64;
    let usec = u32::from_ne_bytes(hdr[4..8].try_into().unwrap()) as u64;
    UNIX_EPOCH + Duration::from_micros(sec * 1_000_000 + usec.min(999_999))
}

impl<'a> Iterator for BpfFrames<'a> {
    type Item = &'a [u8];
    fn next(&mut self) -> Option<&'a [u8]> {
        loop {
            let (range, next) = next_record(self.buf, self.off)?;
            self.off = next;
            // Zero-length captures carry nothing useful; skip them.
            if !range.is_empty() {
                return Some(&self.buf[range]);
            }
        }
    }
}

pub struct Bpf {
    fd: OwnedFd,
    buf: Box<[u8]>,
    filled: usize,
    cursor: usize,
}

fn ioctl_u32(fd: &OwnedFd, req: libc::c_ulong, val: &mut u32, op: &'static str, dev: &str) -> Result<()> {
    // SAFETY: req takes a pointer to u_int.
    let r = unsafe { libc::ioctl(fd.as_raw_fd(), req, val as *mut u32) };
    if r < 0 { Err(Error::io(format!("{op} on {dev}"), io::Error::last_os_error())) } else { Ok(()) }
}

impl Bpf {
    /// Opens the first free `/dev/bpfN` and binds it to `ifname`.
    pub fn open(ifname: &str) -> Result<Self> {
        let (fd, dev) = open_free_bpf()?;
        let mut blen = WANT_BUFSIZE;
        // Must precede BIOCSETIF; the kernel writes back the clamped size.
        ioctl_u32(&fd, sys::BIOCSBLEN, &mut blen, "BIOCSBLEN", &dev)?;
        let mut ifr = IfReq::new(ifname);
        // SAFETY: BIOCSETIF takes struct ifreq.
        if unsafe { libc::ioctl(fd.as_raw_fd(), sys::BIOCSETIF, &mut ifr as *mut IfReq) } < 0 {
            return Err(Error::io(format!("BIOCSETIF {ifname} on {dev}"), io::Error::last_os_error()));
        }
        ioctl_u32(&fd, sys::BIOCGBLEN, &mut blen, "BIOCGBLEN", &dev)?;
        let mut dlt = 0u32;
        ioctl_u32(&fd, sys::BIOCGDLT, &mut dlt, "BIOCGDLT", &dev)?;
        if dlt != sys::DLT_EN10MB {
            return Err(Error::Invalid(format!("{ifname}: unexpected BPF DLT {dlt}, want EN10MB")));
        }
        ioctl_u32(&fd, sys::BIOCIMMEDIATE, &mut 1, "BIOCIMMEDIATE", &dev)?;
        ioctl_u32(&fd, sys::BIOCSSEESENT, &mut 0, "BIOCSSEESENT", &dev)?;
        ioctl_u32(&fd, sys::BIOCSHDRCMPLT, &mut 1, "BIOCSHDRCMPLT", &dev)?;
        // feth already hands every frame to the peer's BPF regardless of destination MAC;
        // promiscuous mode is belt and braces (ZeroTier sets it too). Ignore failure.
        // SAFETY: BIOCPROMISC takes no argument.
        unsafe { libc::ioctl(fd.as_raw_fd(), sys::BIOCPROMISC) };
        Ok(Self { fd, buf: vec![0u8; blen as usize].into_boxed_slice(), filled: 0, cursor: 0 })
    }

    pub fn raw_fd(&self) -> libc::c_int {
        self.fd.as_raw_fd()
    }
    pub fn fd(&self) -> &OwnedFd {
        &self.fd
    }
    pub fn buffer_size(&self) -> usize {
        self.buf.len()
    }

    /// Writes one complete Ethernet frame (dst, src, ethertype, payload; no FCS).
    pub fn send(&self, frame: &[u8]) -> Result<()> {
        if frame.len() < 14 {
            return Err(Error::Invalid(format!("frame too short ({} bytes)", frame.len())));
        }
        // SAFETY: valid slice.
        let n = unsafe { libc::write(self.fd.as_raw_fd(), frame.as_ptr().cast(), frame.len()) };
        if n < 0 {
            return Err(Error::io("BPF write", io::Error::last_os_error()));
        }
        if n as usize != frame.len() {
            return Err(Error::io("BPF write", io::Error::new(io::ErrorKind::WriteZero, "short write")));
        }
        Ok(())
    }

    /// One non-blocking read into the internal buffer. Ok(false) = nothing pending.
    fn fill(&mut self) -> Result<bool> {
        loop {
            // BPF requires the read size to equal the configured buffer length exactly.
            // SAFETY: buffer is valid for buf.len() bytes.
            let n = unsafe { libc::read(self.fd.as_raw_fd(), self.buf.as_mut_ptr().cast(), self.buf.len()) };
            if n < 0 {
                let e = io::Error::last_os_error();
                match e.kind() {
                    io::ErrorKind::Interrupted => continue,
                    io::ErrorKind::WouldBlock => return Ok(false),
                    _ => return Err(Error::io("BPF read", e)),
                }
            }
            self.filled = n as usize;
            self.cursor = 0;
            return Ok(n > 0);
        }
    }

    fn next_buffered(&mut self) -> Option<std::ops::Range<usize>> {
        while let Some((range, next)) = next_record(&self.buf[..self.filled], self.cursor) {
            self.cursor = next;
            if !range.is_empty() {
                return Some(range);
            }
        }
        self.filled = 0;
        self.cursor = 0;
        None
    }

    /// Next received frame, borrowed from the read buffer (valid until the next call).
    /// `timeout`: None blocks, Some(ZERO) never waits. Returns Ok(None) on timeout or EINTR.
    pub fn recv(&mut self, timeout: Option<Duration>) -> Result<Option<&[u8]>> {
        let mut waited = false;
        loop {
            if let Some(r) = self.next_buffered() {
                return Ok(Some(&self.buf[r]));
            }
            if self.fill()? {
                continue;
            }
            if waited || timeout == Some(Duration::ZERO) {
                return Ok(None);
            }
            if !poll_in(self.fd.as_raw_fd(), timeout)? {
                return Ok(None);
            }
            waited = true;
        }
    }

    /// Like `drain`, but also passes each frame's BPF capture time (when macOS handed
    /// it to the interface), so callers can tell how long it waited in the BPF buffer.
    pub fn drain_ts(&mut self, mut f: impl FnMut(&[u8], SystemTime)) -> Result<usize> {
        let mut count = 0;
        loop {
            if self.cursor >= self.filled || self.filled == 0 {
                self.filled = 0;
                self.cursor = 0;
                if count > 0 || !self.fill()? {
                    return Ok(count);
                }
            }
            let Some((range, next)) = next_record(&self.buf[..self.filled], self.cursor) else {
                self.filled = 0;
                self.cursor = 0;
                continue;
            };
            let ts = record_tstamp(&self.buf[self.cursor..]);
            self.cursor = next;
            if !range.is_empty() {
                f(&self.buf[range], ts);
                count += 1;
            }
        }
    }

    /// Kernel BPF counters for this fd (BIOCGSTATS): (frames seen, frames dropped because
    /// both BPF buffers were full, i.e. we did not read fast enough).
    pub fn stats(&self) -> Result<(u32, u32)> {
        let mut st = [0u32; 2];
        // SAFETY: BIOCGSTATS writes a struct bpf_stat { u_int bs_recv, bs_drop }.
        let r = unsafe { libc::ioctl(self.fd.as_raw_fd(), sys::BIOCGSTATS, st.as_mut_ptr()) };
        if r < 0 {
            return Err(Error::io("BIOCGSTATS", io::Error::last_os_error()));
        }
        Ok((st[0], st[1]))
    }

    /// Calls `f` for every frame already buffered plus everything one non-blocking read
    /// returns. Never blocks; returns how many frames were delivered. Use when poll/kqueue
    /// says the fd is readable.
    pub fn drain(&mut self, mut f: impl FnMut(&[u8])) -> Result<usize> {
        let mut count = 0;
        while let Some(r) = self.next_buffered() {
            f(&self.buf[r]);
            count += 1;
        }
        if self.fill()? {
            for frame in BpfFrames::new(&self.buf[..self.filled]) {
                f(frame);
                count += 1;
            }
            self.filled = 0;
            self.cursor = 0;
        }
        Ok(count)
    }
}

/// Waits for POLLIN; Ok(false) on timeout or EINTR.
pub fn poll_in(fd: libc::c_int, timeout: Option<Duration>) -> Result<bool> {
    let ms = match timeout {
        None => -1,
        Some(d) => d.as_millis().min(i32::MAX as u128) as i32,
    };
    let mut pfd = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
    // SAFETY: one valid pollfd.
    let r = unsafe { libc::poll(&mut pfd, 1, ms) };
    if r < 0 {
        let e = io::Error::last_os_error();
        if e.kind() == io::ErrorKind::Interrupted {
            return Ok(false);
        }
        return Err(Error::io("poll", e));
    }
    if r > 0 && pfd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
        return Err(Error::io("poll", io::Error::other("BPF fd error (interface gone?)")));
    }
    Ok(r > 0)
}

fn open_free_bpf() -> Result<(OwnedFd, String)> {
    // macOS creates /dev/bpfN nodes on demand as lower ones are taken; EBUSY means in use.
    let mut last = None;
    for i in 0..256 {
        let dev = format!("/dev/bpf{i}");
        match OpenOptions::new().read(true).write(true).custom_flags(libc::O_NONBLOCK | libc::O_CLOEXEC).open(&dev) {
            Ok(f) => return Ok((f.into(), dev)),
            Err(e) if e.raw_os_error() == Some(libc::EBUSY) => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                last = Some(io::Error::other("no free /dev/bpf device"));
                break;
            }
            Err(e) => return Err(Error::io(format!("open {dev}"), e)),
        }
    }
    Err(Error::io("open /dev/bpf*", last.unwrap_or_else(|| io::Error::other("all /dev/bpf devices busy"))))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Builds a BPF read buffer the way the kernel lays it out (bpf_hdr, frame, pad to 4).
    fn record(buf: &mut Vec<u8>, frame: &[u8], hdrlen: u16) {
        let start = buf.len();
        buf.resize(start + hdrlen as usize, 0);
        buf[start..start + 4].copy_from_slice(&1u32.to_ne_bytes()); // tv_sec
        buf[start + 8..start + 12].copy_from_slice(&(frame.len() as u32).to_ne_bytes());
        buf[start + 12..start + 16].copy_from_slice(&(frame.len() as u32).to_ne_bytes());
        buf[start + 16..start + 18].copy_from_slice(&hdrlen.to_ne_bytes());
        buf.extend_from_slice(frame);
        buf.resize(start + sys::bpf_wordalign(hdrlen as usize + frame.len()), 0xee);
    }

    #[test]
    fn walks_multiple_records_with_padding() {
        let a: Vec<u8> = (0..60).collect(); // aligned
        let b: Vec<u8> = (0..61).map(|x| x as u8 ^ 0x55).collect(); // needs 3 pad bytes
        let c: Vec<u8> = vec![7; 1514];
        let mut buf = Vec::new();
        record(&mut buf, &a, 18); // kernel uses BPF_WORDALIGN(18 + ...) => 18 is the real hdrlen
        record(&mut buf, &b, 18);
        record(&mut buf, &c, 20);
        let got: Vec<&[u8]> = BpfFrames::new(&buf).collect();
        assert_eq!(got, vec![&a[..], &b[..], &c[..]]);
    }

    #[test]
    fn record_timestamp() {
        let mut buf = Vec::new();
        record(&mut buf, &[1; 60], 18);
        buf[4..8].copy_from_slice(&250_000u32.to_ne_bytes());
        assert_eq!(record_tstamp(&buf), UNIX_EPOCH + Duration::from_millis(1250));
    }

    #[test]
    fn stops_on_truncated_record() {
        let mut buf = Vec::new();
        record(&mut buf, &[1; 42], 18);
        record(&mut buf, &[2; 100], 18);
        buf.truncate(buf.len() - 10);
        let got: Vec<&[u8]> = BpfFrames::new(&buf).collect();
        assert_eq!(got.len(), 1);
        // Header itself cut off.
        let mut buf2 = Vec::new();
        record(&mut buf2, &[1; 42], 18);
        buf2.extend_from_slice(&[0; 10]);
        assert_eq!(BpfFrames::new(&buf2).count(), 1);
    }

    #[test]
    fn rejects_bogus_hdrlen_and_skips_empty() {
        let mut buf = Vec::new();
        record(&mut buf, &[], 18);
        record(&mut buf, &[9; 14], 18);
        assert_eq!(BpfFrames::new(&buf).collect::<Vec<_>>(), vec![&[9u8; 14][..]]);
        let mut bad = Vec::new();
        record(&mut bad, &[9; 14], 18);
        bad[16..18].copy_from_slice(&4u16.to_ne_bytes());
        assert_eq!(BpfFrames::new(&bad).count(), 0);
        assert_eq!(BpfFrames::new(&[]).count(), 0);
    }

    #[test]
    fn huge_caplen_does_not_overflow() {
        let mut buf = Vec::new();
        record(&mut buf, &[1; 20], 18);
        buf[8..12].copy_from_slice(&u32::MAX.to_ne_bytes());
        assert_eq!(BpfFrames::new(&buf).count(), 0);
    }
}
