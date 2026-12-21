//! Destroy our feth interfaces on SIGINT/SIGTERM/SIGHUP.
//!
//! Interfaces outlive the process (they are kernel objects), so a killed daemon would leave
//! `fethN` behind with DHCP running on it. Names are kept in a fixed, lock-free registry
//! that the signal handler can read; the handler does only `socket` + `ioctl` + `close`
//! (plain syscalls), then restores the previous disposition and re-raises (or chains to a
//! handler the application installed before us).

use std::sync::Once;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

use crate::sys::{self, IFNAMSIZ};

const SLOTS: usize = 16;
const SIGNALS: [libc::c_int; 3] = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP];

struct Slot {
    used: AtomicBool,
    name: [AtomicU8; IFNAMSIZ],
}

#[allow(clippy::declare_interior_mutable_const)]
const ZB: AtomicU8 = AtomicU8::new(0);
#[allow(clippy::declare_interior_mutable_const)]
const EMPTY: Slot = Slot { used: AtomicBool::new(false), name: [ZB; IFNAMSIZ] };
static REGISTRY: [Slot; SLOTS] = [EMPTY; SLOTS];

/// Previous dispositions, written once before our handlers are installed.
static mut PREV: [std::mem::MaybeUninit<libc::sigaction>; 3] = [std::mem::MaybeUninit::uninit(); 3];
static INSTALLED: AtomicBool = AtomicBool::new(false);
static INSTALL: Once = Once::new();

/// Registers `name` for destruction on a fatal signal. Returns the slot to release later.
pub fn register(name: &str) -> Option<usize> {
    let bytes = sys::ifname(name);
    for (i, slot) in REGISTRY.iter().enumerate() {
        if slot.used.load(Ordering::Relaxed) {
            continue;
        }
        if slot.used.compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed).is_ok() {
            // Publish name bytes; the handler skips a slot whose first byte is still 0.
            for (j, b) in bytes.iter().enumerate().skip(1) {
                slot.name[j].store(*b, Ordering::Relaxed);
            }
            slot.name[0].store(bytes[0], Ordering::Release);
            return Some(i);
        }
    }
    None
}

pub fn unregister(slot: Option<usize>) {
    if let Some(i) = slot {
        REGISTRY[i].name[0].store(0, Ordering::Release);
        REGISTRY[i].used.store(false, Ordering::Release);
    }
}

/// Installs the handlers once per process. Signals the application already ignores are
/// left alone.
pub fn install() {
    INSTALL.call_once(|| unsafe {
        let prev = &raw mut PREV;
        for (i, &sig) in SIGNALS.iter().enumerate() {
            let mut old: libc::sigaction = std::mem::zeroed();
            libc::sigaction(sig, std::ptr::null(), &mut old);
            (*prev)[i].write(old);
        }
        INSTALLED.store(true, Ordering::Release);
        for (i, &sig) in SIGNALS.iter().enumerate() {
            let old = (*prev)[i].assume_init_ref();
            if old.sa_sigaction == libc::SIG_IGN {
                continue;
            }
            let mut sa: libc::sigaction = std::mem::zeroed();
            sa.sa_sigaction = handler as *const () as usize;
            sa.sa_flags = libc::SA_SIGINFO;
            libc::sigemptyset(&mut sa.sa_mask);
            libc::sigaction(sig, &sa, std::ptr::null_mut());
        }
    });
}

/// Destroys every registered interface. Async-signal-safe (syscalls only, no allocation).
pub fn destroy_all_registered() {
    unsafe {
        let s = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
        if s < 0 {
            return;
        }
        for slot in REGISTRY.iter() {
            if slot.name[0].load(Ordering::Acquire) == 0 {
                continue;
            }
            let mut ifr = sys::IfReq::new("");
            for (j, b) in slot.name.iter().enumerate() {
                ifr.name[j] = b.load(Ordering::Relaxed);
            }
            ifr.name[IFNAMSIZ - 1] = 0;
            libc::ioctl(s, sys::SIOCIFDESTROY, &mut ifr as *mut sys::IfReq);
        }
        libc::close(s);
    }
}

extern "C" fn handler(sig: libc::c_int, info: *mut libc::siginfo_t, ctx: *mut libc::c_void) {
    destroy_all_registered();
    if !INSTALLED.load(Ordering::Acquire) {
        return;
    }
    let Some(i) = SIGNALS.iter().position(|&s| s == sig) else { return };
    unsafe {
        let prev = &raw const PREV;
        let old = (*prev)[i].assume_init_ref();
        let h = old.sa_sigaction;
        if h == libc::SIG_DFL {
            libc::sigaction(sig, old, std::ptr::null_mut());
            // Unblock and re-raise so the process dies with the right status.
            let mut set: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut set);
            libc::sigaddset(&mut set, sig);
            libc::pthread_sigmask(libc::SIG_UNBLOCK, &set, std::ptr::null_mut());
            libc::raise(sig);
        } else if h != libc::SIG_IGN {
            if old.sa_flags & libc::SA_SIGINFO != 0 {
                let f: extern "C" fn(libc::c_int, *mut libc::siginfo_t, *mut libc::c_void) = std::mem::transmute(h);
                f(sig, info, ctx);
            } else {
                let f: extern "C" fn(libc::c_int) = std::mem::transmute(h);
                f(sig);
            }
        }
    }
}
