//! System sleep / wake notifications (IOKit IORegisterForSystemPower).
//!
//! `register(handler)` starts a thread with a CFRunLoop that receives the root power
//! domain's messages. `WillSleep` runs the handler synchronously and only then allows the
//! sleep (IOAllowPowerChange), so the handler can deauthenticate, stop the AP and power the
//! chip off first (macOS waits up to 30 s). `CanSleep` (idle sleep query) is always allowed.
//! `Wake` arrives after the system has powered on. Works without root.

use std::ffi::c_void;
use std::sync::OnceLock;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    WillSleep,
    Wake,
}

type Handler = Box<dyn Fn(Event) + Send + Sync>;

const MSG_CAN_SYSTEM_SLEEP: u32 = 0xe000_0270;
const MSG_SYSTEM_WILL_SLEEP: u32 = 0xe000_0280;
const MSG_SYSTEM_HAS_POWERED_ON: u32 = 0xe000_0300;

type IoConnect = u32;
type IoObject = u32;
type NotifyPort = *mut c_void;
type Callback = extern "C" fn(refcon: *mut c_void, service: IoObject, msg: u32, arg: *mut c_void);

#[link(name = "IOKit", kind = "framework")]
unsafe extern "C" {
    fn IORegisterForSystemPower(refcon: *mut c_void, port: *mut NotifyPort, cb: Callback, notifier: *mut IoObject) -> IoConnect;
    fn IONotificationPortGetRunLoopSource(port: NotifyPort) -> *mut c_void;
    fn IOAllowPowerChange(kernel_port: IoConnect, notification_id: isize) -> i32;
}

#[link(name = "CoreFoundation", kind = "framework")]
unsafe extern "C" {
    fn CFRunLoopGetCurrent() -> *mut c_void;
    fn CFRunLoopAddSource(rl: *mut c_void, source: *mut c_void, mode: *const c_void);
    fn CFRunLoopRun();
    static kCFRunLoopDefaultMode: *const c_void;
}

static HANDLER: OnceLock<Handler> = OnceLock::new();
static ROOT_PORT: OnceLock<IoConnect> = OnceLock::new();

extern "C" fn on_power(_refcon: *mut c_void, _service: IoObject, msg: u32, arg: *mut c_void) {
    let root = ROOT_PORT.get().copied().unwrap_or(0);
    match msg {
        MSG_CAN_SYSTEM_SLEEP => unsafe {
            IOAllowPowerChange(root, arg as isize);
        },
        MSG_SYSTEM_WILL_SLEEP => {
            if let Some(h) = HANDLER.get() {
                h(Event::WillSleep);
            }
            unsafe { IOAllowPowerChange(root, arg as isize) };
        }
        MSG_SYSTEM_HAS_POWERED_ON => {
            if let Some(h) = HANDLER.get() {
                h(Event::Wake);
            }
        }
        _ => {}
    }
}

/// Subscribe once per process; later calls are ignored. Returns false if IOKit refused.
pub fn register(handler: Handler) -> bool {
    if HANDLER.set(handler).is_err() {
        return true;
    }
    let (tx, rx) = std::sync::mpsc::channel();
    let spawned = std::thread::Builder::new().name("syspower".into()).spawn(move || unsafe {
        let mut port: NotifyPort = std::ptr::null_mut();
        let mut notifier: IoObject = 0;
        let root = IORegisterForSystemPower(std::ptr::null_mut(), &mut port, on_power, &mut notifier);
        if root == 0 || port.is_null() {
            let _ = tx.send(false);
            return;
        }
        let _ = ROOT_PORT.set(root);
        CFRunLoopAddSource(CFRunLoopGetCurrent(), IONotificationPortGetRunLoopSource(port), kCFRunLoopDefaultMode);
        let _ = tx.send(true);
        CFRunLoopRun();
    });
    spawned.is_ok() && rx.recv().unwrap_or(false)
}
