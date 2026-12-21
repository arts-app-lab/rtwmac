//! USB TX pipeline shared by `connect` and `ap`.
//!
//! The main loop turns Ethernet frames into 802.11 frames (sequence number, CCMP) and
//! pushes them, plus device commands, into one FIFO that a dedicated `usb-tx` thread
//! drains into the dongle (USB TX aggregation). Queue control, in order:
//!
//! 1. Backpressure: the producer of bulk traffic (the feth reader) waits in
//!    [`TxQueue::wait_room`] while more than `HIGH_BYTES` of data are queued, so instead of
//!    dropping, frames stay in the kernel (BPF buffer) until there is room. The watermarks
//!    keep enough queued to cover the USB pipeline (8 transfers in flight x 20 KiB) with
//!    margin.
//! 2. AQM at admission ([`Codel`]): the sojourn time of a frame = how long it already waited
//!    upstream (BPF capture -> now) + the current queue delay. When it has stayed above
//!    `TARGET` for an `INTERVAL`, CoDel drops (before sequence numbers / encryption are
//!    assigned, so no block-ack holes) with the usual interval/sqrt(n) spacing. Bursts pass,
//!    standing queues do not, so latency under load stays near `TARGET`.
//! 3. A hard byte cap as a safety net for producers that do not use backpressure.
//!
//! Control commands (management frames, channel/peer changes, beacons) are never dropped.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// Data bytes queued above which bulk producers wait (backpressure) ...
pub const HIGH_BYTES: usize = 192 * 1024;
/// ... until the queue drains below this.
pub const LOW_BYTES: usize = 96 * 1024;
/// Data beyond this is dropped at admission even without AQM (safety net).
pub const HARD_BYTES: usize = 4 * 1024 * 1024;
/// CoDel target sojourn and interval (the Wi-Fi values mac80211's fq_codel uses).
pub const TARGET: Duration = Duration::from_millis(20);
pub const INTERVAL: Duration = Duration::from_millis(100);
/// Frames at or below this size (TCP ACKs, ARP, DNS, ...) are never AQM-dropped.
pub const AQM_MIN_FRAME: usize = 256;

struct Item<C> {
    cmd: C,
    bytes: usize,
    at: Instant,
}

struct State<C> {
    q: VecDeque<Item<C>>,
    data_bytes: usize,
    closed: bool,
}

#[derive(Default)]
pub struct Stats {
    pub max_bytes: AtomicU64,
    pub max_len: AtomicU64,
    /// Longest time a data frame waited in this queue (us), since last swap.
    pub max_sojourn_us: AtomicU64,
    pub aqm_drops: AtomicU64,
    pub hard_drops: AtomicU64,
    /// Times a producer had to wait for room (backpressure engaged).
    pub waits: AtomicU64,
    pub errors: AtomicU64,
    pub max_cmd_us: AtomicU64,
    pub max_beacon_us: AtomicU64,
}

pub struct TxQueue<C> {
    st: Mutex<State<C>>,
    /// Signalled when an item is pushed or the queue is closed.
    cv_item: Condvar,
    /// Signalled when data drops below LOW_BYTES or the queue is closed.
    cv_room: Condvar,
    pub stats: Stats,
    /// `CLOSE_GEN` when created: a later `close_all` closes this queue.
    close_gen: u64,
}

static CLOSE_GEN: AtomicU64 = AtomicU64::new(0);

/// Close every queue created so far (their consumers drain and see None). For supervisors
/// after a run loop returned on an error path without closing its queue, so its `usb-tx`
/// thread exits and releases the device.
pub fn close_all() {
    CLOSE_GEN.fetch_add(1, Ordering::SeqCst);
}

impl<C> Default for TxQueue<C> {
    fn default() -> Self {
        Self::new()
    }
}

impl<C> TxQueue<C> {
    pub fn new() -> Self {
        TxQueue {
            st: Mutex::new(State { q: VecDeque::new(), data_bytes: 0, closed: false }),
            cv_item: Condvar::new(),
            cv_room: Condvar::new(),
            stats: Stats::default(),
            close_gen: CLOSE_GEN.load(Ordering::SeqCst),
        }
    }

    /// Queue a control command (never dropped).
    pub fn push_ctrl(&self, cmd: C) {
        self.push(cmd, 0);
    }

    /// Queue a data frame of `bytes`. Returns false (dropped) above the hard cap.
    pub fn push_data(&self, cmd: C, bytes: usize) -> bool {
        if self.data_bytes() + bytes > HARD_BYTES {
            self.stats.hard_drops.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        self.push(cmd, bytes.max(1));
        true
    }

    fn push(&self, cmd: C, bytes: usize) {
        let mut st = self.st.lock().unwrap();
        st.data_bytes += bytes;
        st.q.push_back(Item { cmd, bytes, at: Instant::now() });
        self.stats.max_bytes.fetch_max(st.data_bytes as u64, Ordering::Relaxed);
        self.stats.max_len.fetch_max(st.q.len() as u64, Ordering::Relaxed);
        drop(st);
        self.cv_item.notify_one();
    }

    fn take(&self, st: &mut State<C>) -> Option<C> {
        let it = st.q.pop_front()?;
        if it.bytes > 0 {
            let before = st.data_bytes;
            st.data_bytes -= it.bytes;
            if before >= LOW_BYTES && st.data_bytes < LOW_BYTES {
                self.cv_room.notify_all();
            }
            self.stats.max_sojourn_us.fetch_max(it.at.elapsed().as_micros() as u64, Ordering::Relaxed);
        }
        Some(it.cmd)
    }

    /// Next command without blocking.
    pub fn try_pop(&self) -> Option<C> {
        let mut st = self.st.lock().unwrap();
        self.take(&mut st)
    }

    /// Next command; blocks until one arrives. None once closed and empty.
    pub fn pop(&self) -> Option<C> {
        let mut st = self.st.lock().unwrap();
        loop {
            if let Some(c) = self.take(&mut st) {
                return Some(c);
            }
            if st.closed || self.closed_all() {
                return None;
            }
            st = self.cv_item.wait_timeout(st, Duration::from_millis(100)).unwrap().0;
        }
    }

    /// No more pushes; the consumer drains what is queued and then sees None.
    pub fn close(&self) {
        self.st.lock().unwrap().closed = true;
        self.cv_item.notify_all();
        self.cv_room.notify_all();
    }

    fn closed_all(&self) -> bool {
        CLOSE_GEN.load(Ordering::SeqCst) != self.close_gen
    }

    pub fn data_bytes(&self) -> usize {
        self.st.lock().unwrap().data_bytes
    }

    /// How long the oldest queued data frame has waited (zero when no data is queued).
    pub fn head_delay(&self, now: Instant) -> Duration {
        let st = self.st.lock().unwrap();
        if st.data_bytes == 0 {
            return Duration::ZERO;
        }
        st.q.iter().find(|i| i.bytes > 0).map(|i| now.saturating_duration_since(i.at)).unwrap_or_default()
    }

    /// Backpressure for bulk producers: returns at once while data is below HIGH_BYTES;
    /// otherwise waits until it drains below LOW_BYTES, the queue closes or `timeout`.
    /// Returns true when there is room.
    pub fn wait_room(&self, timeout: Duration) -> bool {
        let mut st = self.st.lock().unwrap();
        if st.data_bytes < HIGH_BYTES || st.closed || self.closed_all() {
            return true;
        }
        self.stats.waits.fetch_add(1, Ordering::Relaxed);
        let deadline = Instant::now() + timeout;
        while st.data_bytes >= LOW_BYTES && !st.closed && !self.closed_all() {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return false;
            }
            st = self.cv_room.wait_timeout(st, left.min(Duration::from_millis(100))).unwrap().0;
        }
        true
    }
}

/// CoDel (RFC 8289) control law, evaluated when a frame is admitted rather than at
/// dequeue: the caller supplies the frame's expected sojourn (upstream wait + queue
/// delay) and drops the frame when `should_drop` says so.
#[derive(Debug, Default)]
pub struct Codel {
    first_above: Option<Instant>,
    dropping: bool,
    drop_next: Option<Instant>,
    count: u32,
    last_count: u32,
}

impl Codel {
    fn control_law(t: Instant, count: u32) -> Instant {
        t + INTERVAL.div_f64((count.max(1) as f64).sqrt())
    }

    pub fn should_drop(&mut self, now: Instant, sojourn: Duration) -> bool {
        let ok_to_drop = if sojourn < TARGET {
            self.first_above = None;
            false
        } else {
            match self.first_above {
                None => {
                    self.first_above = Some(now + INTERVAL);
                    false
                }
                Some(t) => now >= t,
            }
        };
        if self.dropping {
            if !ok_to_drop {
                self.dropping = false;
                return false;
            }
            if self.drop_next.is_some_and(|t| now >= t) {
                self.count += 1;
                self.drop_next = Some(Self::control_law(self.drop_next.unwrap(), self.count));
                return true;
            }
            return false;
        }
        if ok_to_drop {
            self.dropping = true;
            // restart near the previous drop rate if we were dropping recently
            let recent = self.drop_next.is_some_and(|t| now.saturating_duration_since(t) < INTERVAL * 16);
            self.count = if recent && self.count > self.last_count + 2 { self.count - self.last_count } else { 1 };
            self.last_count = self.count;
            self.drop_next = Some(Self::control_law(now, self.count));
            return true;
        }
        false
    }

    #[cfg(test)]
    fn dropping(&self) -> bool {
        self.dropping
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, RwLock, RwLockReadGuard};

    /// `close_all` is process-wide: it runs alone, the other tests share.
    static GLOBAL: RwLock<()> = RwLock::new(());
    fn shared() -> RwLockReadGuard<'static, ()> {
        GLOBAL.read().unwrap_or_else(|e| e.into_inner())
    }

    #[test]
    fn fifo_bytes_and_ctrl() {
        let _g = shared();
        let q = TxQueue::<u32>::new();
        q.push_ctrl(1);
        assert!(q.push_data(2, 1500));
        q.push_ctrl(3);
        assert_eq!(q.data_bytes(), 1500);
        assert_eq!(q.try_pop(), Some(1));
        assert_eq!(q.try_pop(), Some(2));
        assert_eq!(q.data_bytes(), 0);
        assert_eq!(q.try_pop(), Some(3));
        assert_eq!(q.try_pop(), None);
        q.close();
        assert_eq!(q.pop(), None);
    }

    #[test]
    fn close_all_closes_existing_queues_only() {
        let _g = GLOBAL.write().unwrap_or_else(|e| e.into_inner());
        let q = TxQueue::<u32>::new();
        q.push_ctrl(1);
        close_all();
        let later = TxQueue::<u32>::new();
        assert_eq!(q.pop(), Some(1), "drains first");
        assert_eq!(q.pop(), None);
        later.push_ctrl(2);
        assert_eq!(later.pop(), Some(2));
        assert_eq!(later.try_pop(), None);
    }

    #[test]
    fn hard_cap_drops_data_only() {
        let _g = shared();
        let q = TxQueue::<u32>::new();
        let mut n = 0;
        while q.push_data(0, 3000) {
            n += 1;
        }
        assert_eq!(n, HARD_BYTES / 3000);
        q.push_ctrl(7); // control always goes in
        assert_eq!(q.stats.hard_drops.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn backpressure_waits_until_low_watermark() {
        let _g = shared();
        let q = Arc::new(TxQueue::<u32>::new());
        assert!(q.wait_room(Duration::ZERO));
        while q.data_bytes() < HIGH_BYTES {
            q.push_data(0, 1500);
        }
        assert!(!q.wait_room(Duration::from_millis(5)), "full queue, no consumer: times out");
        let q2 = q.clone();
        let consumer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(20));
            while q2.data_bytes() >= LOW_BYTES {
                q2.try_pop();
            }
        });
        assert!(q.wait_room(Duration::from_secs(2)));
        assert!(q.data_bytes() < LOW_BYTES);
        consumer.join().unwrap();
    }

    #[test]
    fn codel_passes_bursts_and_drops_standing_queue() {
        let _g = shared();
        let mut c = Codel::default();
        let t0 = Instant::now();
        let ms = |n: u64| t0 + Duration::from_millis(n);
        // a 50 ms burst above target is tolerated
        for i in 0..50 {
            assert!(!c.should_drop(ms(i), Duration::from_millis(40)));
        }
        assert!(!c.should_drop(ms(51), Duration::from_millis(5)));
        // a standing queue: first drop after INTERVAL, then faster and faster
        let mut drops = vec![];
        for i in 100..600 {
            if c.should_drop(ms(i), Duration::from_millis(40)) {
                drops.push(i);
            }
        }
        assert_eq!(drops[0], 200);
        assert!(drops.len() >= 5, "{drops:?}");
        let gaps: Vec<u64> = drops.windows(2).map(|w| w[1] - w[0]).collect();
        assert!(gaps.windows(2).all(|g| g[1] <= g[0]), "{gaps:?}");
        // below target again: stop dropping
        assert!(!c.should_drop(ms(601), Duration::from_millis(1)));
        assert!(!c.dropping());
    }
}
