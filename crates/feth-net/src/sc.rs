//! Minimal SystemConfiguration.framework bindings: SCPreferences (persistent network
//! configuration, /Library/Preferences/SystemConfiguration/preferences.plist) and
//! SCDynamicStore (configd's live state). Only public API from the macOS SDK headers.

use std::ffi::{CStr, c_char, c_int, c_void};
use std::io;

use core_foundation::base::{CFType, TCFType};
use core_foundation::string::CFString;
use core_foundation_sys::base::{Boolean, CFAllocatorRef, CFRelease, CFTypeRef};
use core_foundation_sys::string::CFStringRef;

use crate::plist::Plist;
use crate::{Error, Result};

type SCPreferencesRef = *const c_void;
type SCDynamicStoreRef = *const c_void;

#[link(name = "SystemConfiguration", kind = "framework")]
unsafe extern "C" {
    fn SCPreferencesCreate(allocator: CFAllocatorRef, name: CFStringRef, prefs_id: CFStringRef) -> SCPreferencesRef;
    fn SCPreferencesLock(prefs: SCPreferencesRef, wait: Boolean) -> Boolean;
    fn SCPreferencesUnlock(prefs: SCPreferencesRef) -> Boolean;
    fn SCPreferencesCommitChanges(prefs: SCPreferencesRef) -> Boolean;
    fn SCPreferencesApplyChanges(prefs: SCPreferencesRef) -> Boolean;
    fn SCPreferencesSynchronize(prefs: SCPreferencesRef);
    fn SCPreferencesGetValue(prefs: SCPreferencesRef, key: CFStringRef) -> CFTypeRef;
    fn SCPreferencesPathSetValue(prefs: SCPreferencesRef, path: CFStringRef, value: CFTypeRef) -> Boolean;
    fn SCPreferencesPathSetLink(prefs: SCPreferencesRef, path: CFStringRef, link: CFStringRef) -> Boolean;
    fn SCPreferencesPathRemoveValue(prefs: SCPreferencesRef, path: CFStringRef) -> Boolean;

    fn SCDynamicStoreCreate(
        allocator: CFAllocatorRef,
        name: CFStringRef,
        callout: *const c_void,
        context: *mut c_void,
    ) -> SCDynamicStoreRef;
    fn SCDynamicStoreCopyValue(store: SCDynamicStoreRef, key: CFStringRef) -> CFTypeRef;
    fn SCDynamicStoreAddTemporaryValue(store: SCDynamicStoreRef, key: CFStringRef, value: CFTypeRef) -> Boolean;
    fn SCDynamicStoreSetValue(store: SCDynamicStoreRef, key: CFStringRef, value: CFTypeRef) -> Boolean;
    fn SCDynamicStoreRemoveValue(store: SCDynamicStoreRef, key: CFStringRef) -> Boolean;

    fn SCError() -> c_int;
    fn SCErrorString(status: c_int) -> *const c_char;
}

const K_SC_STATUS_ACCESS_ERROR: c_int = 1003;
const K_SC_STATUS_NO_KEY: c_int = 1004;
const K_SC_STATUS_STALE: c_int = 3005;

const SESSION_NAME: &str = "rtwmac";

fn last_error(op: impl Into<String>) -> Error {
    // SAFETY: plain calls; SCErrorString returns a static C string.
    let code = unsafe { SCError() };
    let op = op.into();
    if code == K_SC_STATUS_ACCESS_ERROR {
        return Error::PermissionDenied { op };
    }
    let msg = unsafe {
        let p = SCErrorString(code);
        if p.is_null() { format!("SC error {code}") } else { CStr::from_ptr(p).to_string_lossy().into_owned() }
    };
    Error::Io { op, source: io::Error::other(format!("{msg} ({code})")) }
}

fn ok(r: Boolean, op: impl FnOnce() -> String) -> Result<()> {
    if r != 0 { Ok(()) } else { Err(last_error(op())) }
}

/// Owned CF object (released on drop).
struct Owned(CFTypeRef);
impl Drop for Owned {
    fn drop(&mut self) {
        // SAFETY: we hold one reference from a Create/Copy call.
        unsafe { CFRelease(self.0) };
    }
}
// SAFETY: SCPreferences / SCDynamicStore objects may be used from any thread, one at a time.
unsafe impl Send for Owned {}

/// A session on the system network preferences.
pub struct Prefs {
    p: Owned,
    locked: bool,
}

impl Prefs {
    pub fn open() -> Result<Prefs> {
        let name = CFString::new(SESSION_NAME);
        // SAFETY: NULL prefsID = the default preferences.plist.
        let p = unsafe { SCPreferencesCreate(std::ptr::null(), name.as_concrete_TypeRef(), std::ptr::null()) };
        if p.is_null() {
            return Err(last_error("SCPreferencesCreate"));
        }
        Ok(Prefs { p: Owned(p), locked: false })
    }

    /// Exclusive lock for a read-modify-write. Re-reads the file first so we never write
    /// on top of a stale copy.
    pub fn lock(&mut self) -> Result<()> {
        // SAFETY: valid prefs.
        unsafe { SCPreferencesSynchronize(self.p.0) };
        let r = unsafe { SCPreferencesLock(self.p.0, 1) };
        if r == 0 && unsafe { SCError() } == K_SC_STATUS_STALE {
            unsafe { SCPreferencesSynchronize(self.p.0) };
            ok(unsafe { SCPreferencesLock(self.p.0, 1) }, || "SCPreferencesLock".into())?;
        } else {
            ok(r, || "SCPreferencesLock (network preferences)".into())?;
        }
        self.locked = true;
        Ok(())
    }

    /// Writes preferences.plist and tells configd to apply them, then unlocks.
    pub fn commit_and_apply(&mut self) -> Result<()> {
        // SAFETY: valid prefs.
        ok(unsafe { SCPreferencesCommitChanges(self.p.0) }, || "SCPreferencesCommitChanges".into())?;
        ok(unsafe { SCPreferencesApplyChanges(self.p.0) }, || "SCPreferencesApplyChanges".into())?;
        self.unlock();
        Ok(())
    }

    pub fn unlock(&mut self) {
        if self.locked {
            // SAFETY: valid prefs.
            unsafe { SCPreferencesUnlock(self.p.0) };
            self.locked = false;
        }
    }

    /// Top-level key ("CurrentSet", "NetworkServices", "Sets", ...).
    pub fn get(&self, key: &str) -> Option<Plist> {
        let k = CFString::new(key);
        // SAFETY: Get rule: borrowed from the prefs object.
        let v = unsafe { SCPreferencesGetValue(self.p.0, k.as_concrete_TypeRef()) };
        if v.is_null() {
            return None;
        }
        Some(Plist::from_cf(&unsafe { CFType::wrap_under_get_rule(v) }))
    }

    pub fn path_set(&mut self, path: &str, dict: &Plist) -> Result<()> {
        let cf = match dict {
            Plist::Dict(_) => dict.to_cf(),
            _ => None,
        }
        .ok_or_else(|| Error::Invalid(format!("refusing to write non-dictionary/unknown data at {path}")))?;
        let p = CFString::new(path);
        // SAFETY: valid prefs, path and dictionary.
        ok(unsafe { SCPreferencesPathSetValue(self.p.0, p.as_concrete_TypeRef(), cf.as_CFTypeRef()) }, || {
            format!("SCPreferencesPathSetValue {path}")
        })
    }

    pub fn path_set_link(&mut self, path: &str, target: &str) -> Result<()> {
        let (p, t) = (CFString::new(path), CFString::new(target));
        // SAFETY: valid prefs and strings.
        ok(unsafe { SCPreferencesPathSetLink(self.p.0, p.as_concrete_TypeRef(), t.as_concrete_TypeRef()) }, || {
            format!("SCPreferencesPathSetLink {path} -> {target}")
        })
    }

    /// Removes `path`; a path that does not exist is not an error.
    pub fn path_remove(&mut self, path: &str) -> Result<()> {
        let p = CFString::new(path);
        // SAFETY: valid prefs and string.
        let r = unsafe { SCPreferencesPathRemoveValue(self.p.0, p.as_concrete_TypeRef()) };
        if r == 0 && unsafe { SCError() } == K_SC_STATUS_NO_KEY {
            return Ok(());
        }
        ok(r, || format!("SCPreferencesPathRemoveValue {path}"))
    }
}

impl Drop for Prefs {
    fn drop(&mut self) {
        self.unlock();
    }
}

/// A session on configd's dynamic store. Temporary values added through it disappear when
/// it is dropped (or the process dies).
pub struct Store(Owned);

impl Store {
    pub fn open() -> Result<Store> {
        let name = CFString::new(SESSION_NAME);
        // SAFETY: no callout = no notifications.
        let s = unsafe {
            SCDynamicStoreCreate(std::ptr::null(), name.as_concrete_TypeRef(), std::ptr::null(), std::ptr::null_mut())
        };
        if s.is_null() {
            return Err(last_error("SCDynamicStoreCreate"));
        }
        Ok(Store(Owned(s)))
    }

    pub fn get(&self, key: &str) -> Option<Plist> {
        let k = CFString::new(key);
        // SAFETY: Copy rule: we own the result.
        let v = unsafe { SCDynamicStoreCopyValue(self.0.0, k.as_concrete_TypeRef()) };
        if v.is_null() {
            return None;
        }
        Some(Plist::from_cf(&unsafe { CFType::wrap_under_create_rule(v) }))
    }

    /// Sets `key` as a session-owned (temporary) value: removed automatically when this
    /// Store is dropped or the process exits.
    pub fn set_temporary(&self, key: &str, value: &Plist) -> Result<()> {
        let cf = value.to_cf().ok_or_else(|| Error::Invalid(format!("unencodable value for {key}")))?;
        let k = CFString::new(key);
        // SAFETY: valid store/key/value.
        unsafe {
            if SCDynamicStoreAddTemporaryValue(self.0.0, k.as_concrete_TypeRef(), cf.as_CFTypeRef()) != 0 {
                return Ok(());
            }
            // Already there (ours from an earlier call): update in place, it stays ours.
            ok(SCDynamicStoreSetValue(self.0.0, k.as_concrete_TypeRef(), cf.as_CFTypeRef()), || {
                format!("SCDynamicStoreSetValue {key}")
            })
        }
    }

    pub fn remove(&self, key: &str) -> Result<()> {
        let k = CFString::new(key);
        // SAFETY: valid store/key.
        let r = unsafe { SCDynamicStoreRemoveValue(self.0.0, k.as_concrete_TypeRef()) };
        if r == 0 && unsafe { SCError() } == K_SC_STATUS_NO_KEY {
            return Ok(());
        }
        ok(r, || format!("SCDynamicStoreRemoveValue {key}"))
    }
}
