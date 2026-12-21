//! Per-TID A-MPDU receive reorder buffer (sequence-number window, 802.11
//! "immediate block ack" scoreboard semantics, like mac80211's
//! `ieee80211_sta_manage_reorder_buf`).

use std::time::{Duration, Instant};

const SN_MASK: u16 = 0x0fff;

#[inline]
pub fn sn_sub(a: u16, b: u16) -> u16 {
    a.wrapping_sub(b) & SN_MASK
}
#[inline]
pub fn sn_add(a: u16, b: u16) -> u16 {
    a.wrapping_add(b) & SN_MASK
}
/// `a` is before `b` in modulo-4096 sequence space.
#[inline]
pub fn sn_less(a: u16, b: u16) -> bool {
    sn_sub(a, b) > 2048
}

pub struct ReorderBuf<T> {
    head: u16,
    head_idx: usize,
    slots: Vec<Option<(T, Instant)>>,
    count: usize,
}

impl<T> ReorderBuf<T> {
    pub fn new(ssn: u16, size: u16) -> Self {
        let size = size.clamp(1, 64) as usize;
        ReorderBuf { head: ssn & SN_MASK, head_idx: 0, slots: (0..size).map(|_| None).collect(), count: 0 }
    }

    /// Next expected sequence number (window start).
    pub fn head(&self) -> u16 {
        self.head
    }

    pub fn size(&self) -> u16 {
        self.slots.len() as u16
    }

    /// Frames currently held back.
    pub fn buffered(&self) -> usize {
        self.count
    }

    fn advance(&mut self) {
        self.head = sn_add(self.head, 1);
        self.head_idx = (self.head_idx + 1) % self.slots.len();
    }

    fn release_ready(&mut self, out: &mut Vec<T>) {
        while let Some((x, _)) = self.slots[self.head_idx].take() {
            self.count -= 1;
            out.push(x);
            self.advance();
        }
    }

    /// Release everything before `nh` (skipping holes) and set head = `nh`.
    /// Returns the number of sequence numbers skipped without a frame.
    fn release_until(&mut self, nh: u16, out: &mut Vec<T>) -> u16 {
        let mut holes = 0;
        while self.head != nh && self.count > 0 {
            if let Some((x, _)) = self.slots[self.head_idx].take() {
                self.count -= 1;
                out.push(x);
            } else {
                holes += 1;
            }
            self.advance();
        }
        if self.head != nh {
            // Window empty: jump (slot index alignment is arbitrary then).
            holes += sn_sub(nh, self.head);
            self.head = nh;
        }
        holes
    }

    /// Insert MPDU `sn`; in-order frames (and any now-contiguous buffered
    /// ones) go to `out`. Returns false if the frame was dropped as old or
    /// duplicate.
    pub fn insert(&mut self, sn: u16, item: T, now: Instant, out: &mut Vec<T>) -> bool {
        let sn = sn & SN_MASK;
        if sn_less(sn, self.head) {
            return false;
        }
        let size = self.slots.len() as u16;
        if sn_sub(sn, self.head) >= size {
            // Beyond the window: slide it so `sn` is the last slot.
            let nh = sn_add(sn, 1).wrapping_sub(size) & SN_MASK;
            let _ = self.release_until(nh, out);
            self.release_ready(out);
        }
        let off = sn_sub(sn, self.head) as usize;
        if off == 0 && self.slots[self.head_idx].is_none() {
            out.push(item);
            self.advance();
            self.release_ready(out);
            return true;
        }
        let idx = (self.head_idx + off) % self.slots.len();
        if self.slots[idx].is_some() {
            return false;
        }
        self.slots[idx] = Some((item, now));
        self.count += 1;
        true
    }

    /// Block Ack Request / window move to `ssn`: release everything before it.
    /// Returns the number of sequence numbers skipped without a frame.
    pub fn move_head(&mut self, ssn: u16, out: &mut Vec<T>) -> u16 {
        let ssn = ssn & SN_MASK;
        if !sn_less(self.head, ssn) {
            return 0;
        }
        let h = self.release_until(ssn, out);
        self.release_ready(out);
        h
    }

    /// Give up on holes in front of frames buffered for at least `timeout`.
    /// Returns (number of flushes, sequence numbers skipped).
    pub fn flush_timed_out(&mut self, now: Instant, timeout: Duration, out: &mut Vec<T>) -> (u32, u32) {
        let (mut flushes, mut holes) = (0u32, 0u32);
        while self.count > 0 {
            let n = self.slots.len();
            let Some(k) = (0..n).find(|k| self.slots[(self.head_idx + k) % n].is_some()) else { break };
            let (_, t) = self.slots[(self.head_idx + k) % n].as_ref().unwrap();
            if now.duration_since(*t) < timeout {
                break;
            }
            let nh = sn_add(self.head, k as u16);
            flushes += 1;
            holes += self.release_until(nh, out) as u32;
            self.release_ready(out);
        }
        (flushes, holes)
    }

    /// Release all buffered frames in order (session teardown).
    pub fn flush_all(&mut self, out: &mut Vec<T>) {
        while self.count > 0 {
            if let Some((x, _)) = self.slots[self.head_idx].take() {
                self.count -= 1;
                out.push(x);
            }
            self.advance();
        }
    }

    /// Earliest time a buffered frame times out, if any.
    pub fn next_timeout(&self, timeout: Duration) -> Option<Instant> {
        self.slots.iter().flatten().map(|(_, t)| *t + timeout).min()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_passthrough_and_reorder() {
        let t0 = Instant::now();
        let mut r = ReorderBuf::new(4094, 8);
        let mut out = vec![];
        assert!(r.insert(4094, 1, t0, &mut out));
        assert_eq!(out, vec![1]);
        out.clear();
        assert!(r.insert(0, 3, t0, &mut out)); // hole at 4095
        assert!(r.insert(1, 4, t0, &mut out));
        assert!(out.is_empty());
        assert!(!r.insert(0, 3, t0, &mut out)); // dup
        assert!(r.insert(4095, 2, t0, &mut out));
        assert_eq!(out, vec![2, 3, 4]);
        assert_eq!(r.head(), 2);
        assert!(!r.insert(4095, 9, t0, &mut out)); // old
        assert_eq!(r.buffered(), 0);
    }

    #[test]
    fn window_slide_bar_and_timeout() {
        let t0 = Instant::now();
        let mut r = ReorderBuf::new(10, 4);
        let mut out = vec![];
        r.insert(11, 11, t0, &mut out);
        r.insert(12, 12, t0, &mut out);
        // 15 is outside [10, 14) -> head moves to 12: releases 11 (hole 10 skipped)
        r.insert(15, 15, t0, &mut out);
        assert_eq!(out, vec![11, 12]);
        assert_eq!(r.head(), 13);
        out.clear();
        r.move_head(14, &mut out); // BAR: 13 lost
        assert!(out.is_empty());
        assert_eq!(r.head(), 14);
        // timeout releases 15 past hole 14
        r.flush_timed_out(t0 + Duration::from_millis(50), Duration::from_millis(100), &mut out);
        assert!(out.is_empty());
        assert_eq!(r.next_timeout(Duration::from_millis(100)), Some(t0 + Duration::from_millis(100)));
        r.flush_timed_out(t0 + Duration::from_millis(100), Duration::from_millis(100), &mut out);
        assert_eq!(out, vec![15]);
        assert_eq!(r.head(), 16);
        // BAR backwards is ignored
        r.move_head(5, &mut out);
        assert_eq!(r.head(), 16);
    }
}
