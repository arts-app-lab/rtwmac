//! Session supervisor: keeps a mode (station / AP run loop) alive across unplug/replug,
//! wedged or hung chips and system sleep, and makes sure the chip is powered off on every
//! way out.
//!
//! - [`run_once`] runs one attempt of a mode with a health monitor and classifies how it
//!   ended ([`Exit`]): the monitor stops the mode (global STOP: clean deauth, feth / pf /
//!   forwarding teardown) when the adapter is gone, wedged or its firmware hangs, or the
//!   system is about to sleep. Afterwards every adapter is powered off
//!   (`rtw_usb::shutdown_all`), whatever state the mode left it in.
//! - [`supervise`] loops over `run_once`: waits for the dongle after an unplug, re-inits
//!   after a firmware hang, parks across sleep, and returns only for a user stop or an error
//!   the caller should handle (`Exit::Fatal`, repeated `Exit::Wedged`).
//! - [`install`] (idempotent, called by both): panic hook + atexit that power the chip off,
//!   IOKit sleep/wake notifications, and debug signals: SIGUSR1 = reset the adapter's port
//!   on its hub behind the OS's back (the adapter stops answering: a real wedge, recovered
//!   by re-enumeration), SIGUSR2 = run the sleep handler, wait 3 s, run the wake handler.
//!   Test knobs: RTWMAC_TEST_PANIC_AFTER=SECS, and in rtw-usb RTWMAC_SIMULATE_WEDGE=N,
//!   RTWMAC_SIMULATE_RX_HANG=SECS.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, Once};
use std::time::{Duration, Instant};

use super::{Res, SIGNALED, STOP, log};
use crate::syspower;

/// How one run of a mode ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Exit {
    /// The user / caller asked it to stop, or the mode ended by itself without error.
    Stopped,
    /// The adapter was unplugged (or re-enumerated).
    DeviceGone,
    /// The adapter stopped answering control transfers.
    Wedged(String),
    /// Firmware / RX path dead while control transfers work.
    FirmwareHang(String),
    /// Stopped for system sleep; the chip is off.
    Sleep,
    /// Any other error from the mode.
    Fatal(String),
}

/// Sleep requested (from IOKit or SIGUSR2) and not yet woken.
static ASLEEP: AtomicBool = AtomicBool::new(false);
/// A mode is running under `run_once`.
static ACTIVE: Mutex<bool> = Mutex::new(false);
static CV: Condvar = Condvar::new();
static SIM_UNPLUG: AtomicBool = AtomicBool::new(false);
static SIM_SLEEP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_usr1(_: libc::c_int) {
    SIM_UNPLUG.store(true, Ordering::SeqCst);
}
extern "C" fn on_usr2(_: libc::c_int) {
    SIM_SLEEP.store(true, Ordering::SeqCst);
}
extern "C" fn at_exit() {
    rtw_usb::shutdown_all();
}

/// System is about to sleep: stop the running mode (deauth / AP stop happen in its normal
/// shutdown path), wait for it, power every adapter off. Blocks (<= 20 s).
/// True between a will-sleep notification and the matching wake.
pub fn is_asleep() -> bool {
    ASLEEP.load(Ordering::SeqCst)
}

pub fn will_sleep() {
    log("system will sleep: stopping the radio and powering the adapter off");
    ASLEEP.store(true, Ordering::SeqCst);
    let mut active = ACTIVE.lock().unwrap();
    if *active {
        STOP.store(true, Ordering::SeqCst);
        let deadline = Instant::now() + Duration::from_secs(20);
        while *active && Instant::now() < deadline {
            active = CV.wait_timeout(active, Duration::from_millis(100)).unwrap().0;
        }
    }
    drop(active);
    rtw_usb::shutdown_all();
    log("ready for sleep");
}

/// System woke up: let the supervisor start the mode again.
pub fn did_wake() {
    log("system woke up: restarting the radio");
    ASLEEP.store(false, Ordering::SeqCst);
    CV.notify_all();
}

/// Panic hook, atexit, sleep/wake notifications and debug signals (once per process).
pub fn install() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let prev = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            prev(info);
            rtw_usb::shutdown_all();
        }));
        unsafe {
            libc::atexit(at_exit);
            libc::signal(libc::SIGUSR1, on_usr1 as extern "C" fn(libc::c_int) as libc::sighandler_t);
            libc::signal(libc::SIGUSR2, on_usr2 as extern "C" fn(libc::c_int) as libc::sighandler_t);
        }
        if !syspower::register(Box::new(|e| match e {
            syspower::Event::WillSleep => will_sleep(),
            syspower::Event::Wake => did_wake(),
        })) {
            log("warning: could not register for sleep/wake notifications");
        }
        let _ = std::thread::Builder::new().name("debug-signals".into()).spawn(|| {
            // RTWMAC_TEST_PANIC_AFTER=SECS: panic on this thread once (tests the panic hook)
            let panic_at = std::env::var("RTWMAC_TEST_PANIC_AFTER").ok().and_then(|v| v.parse::<u64>().ok()).map(|s| Instant::now() + Duration::from_secs(s));
            loop {
                if panic_at.is_some_and(|t| Instant::now() >= t) {
                    panic!("RTWMAC_TEST_PANIC_AFTER: test panic");
                }
                std::thread::sleep(Duration::from_millis(100));
                if SIM_SLEEP.swap(false, Ordering::SeqCst) {
                    log("SIGUSR2: simulating system sleep (3 s) and wake");
                    will_sleep();
                    std::thread::sleep(Duration::from_secs(3));
                    did_wake();
                }
                if SIM_UNPLUG.swap(false, Ordering::SeqCst) {
                    log("SIGUSR1: resetting the adapter's hub port (unplug / wedge simulation)");
                    if let Err(e) = rtw_usb::debug_reenumerate_all() {
                        log(&format!("re-enumeration failed: {e}"));
                    }
                }
            }
        });
    });
}

pub fn dongle_present() -> bool {
    use nusb::MaybeFuture;
    nusb::list_devices()
        .wait()
        .map(|mut it| it.any(|d| rtw_usb::USB_IDS.contains(&(d.vendor_id(), d.product_id()))))
        .unwrap_or(false)
}

fn set_active(on: bool) {
    *ACTIVE.lock().unwrap() = on;
    CV.notify_all();
}

/// Run one attempt of a mode (which must honour the global STOP flag, like the
/// `run_connect` / `ap::run` loops) and report how it ended. The chip is powered off
/// afterwards in every case.
pub fn run_once(run_mode: &mut dyn FnMut() -> Res<()>, user_stop: &dyn Fn() -> bool) -> Exit {
    install();
    if ASLEEP.load(Ordering::SeqCst) {
        return Exit::Sleep;
    }
    set_active(true);
    let reason: Arc<Mutex<Option<Exit>>> = Arc::new(Mutex::new(None));
    let done = Arc::new(AtomicBool::new(false));
    let monitor = {
        let (reason, done) = (reason.clone(), done.clone());
        std::thread::Builder::new().name("session-monitor".into()).spawn(move || {
            while !done.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(250));
                if reason.lock().unwrap().is_some() {
                    continue;
                }
                let r = if ASLEEP.load(Ordering::SeqCst) {
                    Some(Exit::Sleep)
                } else {
                    match rtw_usb::health_all() {
                        rtw_usb::Health::Ok => None,
                        rtw_usb::Health::Gone => Some(Exit::DeviceGone),
                        rtw_usb::Health::Wedged => Some(Exit::Wedged("control transfers time out".into())),
                        rtw_usb::Health::FirmwareHang(w) => Some(Exit::FirmwareHang(w)),
                    }
                };
                if let Some(r) = r {
                    log(&format!("session: {r:?}; stopping the mode"));
                    *reason.lock().unwrap() = Some(r);
                    STOP.store(true, Ordering::SeqCst);
                }
            }
        })
    };
    let r = match std::panic::catch_unwind(std::panic::AssertUnwindSafe(&mut *run_mode)) {
        Ok(r) => r,
        Err(_) => Err("mode panicked".into()),
    };
    done.store(true, Ordering::SeqCst);
    if let Ok(m) = monitor {
        let _ = m.join();
    }
    let health = rtw_usb::health_all();
    // Let threads the mode left behind on an error path (feth reader, USB RX) see STOP and
    // drop their handles (feth teardown), then power off whatever is still on.
    STOP.store(true, Ordering::SeqCst);
    crate::txq::close_all();
    std::thread::sleep(Duration::from_millis(300));
    rtw_usb::shutdown_all();
    if !user_stop() {
        STOP.store(false, Ordering::SeqCst);
    }
    set_active(false);

    if user_stop() {
        return Exit::Stopped;
    }
    if let Some(x) = reason.lock().unwrap().take() {
        return x;
    }
    match r {
        Ok(()) => Exit::Stopped,
        Err(e) => {
            let usb = e.downcast_ref::<rtw_usb::Error>();
            let msg = e.to_string();
            if health == rtw_usb::Health::Gone
                || matches!(usb, Some(rtw_usb::Error::Disconnected | rtw_usb::Error::NotFound))
                || msg.contains("disconnected")
            {
                Exit::DeviceGone
            } else if let Some(rtw_usb::Error::Wedged(w)) = usb {
                Exit::Wedged(w.clone())
            } else if health == rtw_usb::Health::Wedged {
                Exit::Wedged(msg)
            } else {
                Exit::Fatal(msg)
            }
        }
    }
}

/// Keep a mode running until the user stops it or it fails in a way the caller has to
/// handle. Returns `Exit::Stopped` or `Exit::Fatal` (also after 3 wedges in a row).
pub fn supervise(name: &str, run_mode: &mut dyn FnMut() -> Res<()>, user_stop: &dyn Fn() -> bool) -> Exit {
    install();
    let mut wedges = 0;
    let mut waiting_logged = false;
    loop {
        if user_stop() {
            return Exit::Stopped;
        }
        if ASLEEP.load(Ordering::SeqCst) {
            let g = ACTIVE.lock().unwrap();
            let _ = CV.wait_timeout(g, Duration::from_millis(500));
            continue;
        }
        if !dongle_present() {
            if !waiting_logged {
                log(&format!("{name}: waiting for the dongle"));
                waiting_logged = true;
            }
            std::thread::sleep(Duration::from_millis(500));
            continue;
        }
        waiting_logged = false;
        match run_once(run_mode, user_stop) {
            Exit::Stopped => return Exit::Stopped,
            Exit::Sleep => log(&format!("{name}: parked for sleep")),
            Exit::DeviceGone => {
                log(&format!("{name}: dongle gone; restarting when it is back"));
                // give the OS time to drop the old device (re-enumeration / unplug bounce)
                std::thread::sleep(Duration::from_secs(1));
            }
            Exit::FirmwareHang(w) => log(&format!("{name}: firmware hang ({w}); re-initialising")),
            Exit::Wedged(w) => {
                wedges += 1;
                if wedges >= 3 {
                    return Exit::Fatal(format!("adapter wedged: {w}"));
                }
                log(&format!("{name}: adapter wedged ({w}); recovering"));
                std::thread::sleep(Duration::from_secs(2));
                continue;
            }
            Exit::Fatal(e) => return Exit::Fatal(e),
        }
        wedges = 0;
    }
}

/// `rtwmac run supervised connect|ap ARGS...`: the foreground modes under [`supervise`].
pub fn cli(args: &[String]) -> Res<()> {
    let (mode, rest) = args.split_first().ok_or("usage: rtwmac run supervised connect|ap ARGS...")?;
    let rest = rest.to_vec();
    let mut f: Box<dyn FnMut() -> Res<()>> = match mode.as_str() {
        "connect" => Box::new(move || super::connect(&rest)),
        "ap" => Box::new(move || super::ap::run(&rest)),
        m => return Err(format!("unknown mode {m:?}").into()),
    };
    let user_stop = || SIGNALED.load(Ordering::SeqCst);
    match supervise(mode, &mut *f, &user_stop) {
        Exit::Fatal(e) => Err(e.into()),
        _ => Ok(()),
    }
}
