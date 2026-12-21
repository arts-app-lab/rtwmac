//! Control socket: `/var/run/rtwmac.sock`, root:admin 0660, so an admin user's `rtwmac`
//! talks to the root daemon without sudo.
//!
//! Protocol: line-delimited JSON. The client writes one request object per line, e.g.
//! `{"cmd":"status"}`, and reads one response object per line: `{"ok":true,...}` or
//! `{"ok":false,"error":"..."}` (plus `"need_psk":true` when `connect` needs a passphrase).
//! Commands: status, scan, connect {ssid, psk?, save?, open?, priority?}, disconnect,
//! forget {ssid}, ap_start {ssid?, channel?, width?, uplink?, new_psk?}, ap_stop.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};

use super::{Res, log};

pub const DEFAULT_SOCKET: &str = "/var/run/rtwmac.sock";
/// gid of the `admin` group on macOS.
const ADMIN_GID: libc::gid_t = 80;
/// Longest request line we accept.
const MAX_LINE: usize = 64 * 1024;

pub fn socket_path(arg: Option<&str>) -> PathBuf {
    arg.map(PathBuf::from)
        .or_else(|| std::env::var_os("RTWMAC_SOCK").map(PathBuf::from))
        .unwrap_or_else(|| DEFAULT_SOCKET.into())
}

pub fn err(msg: impl std::fmt::Display) -> Value {
    json!({"ok": false, "error": msg.to_string()})
}

pub type Handler = Arc<dyn Fn(Value) -> Value + Send + Sync>;

/// Bind the socket (replacing a stale one) and serve each connection on its own thread.
pub fn serve(path: &Path, handler: Handler) -> Res<()> {
    if path.exists() {
        if UnixStream::connect(path).is_ok() {
            return Err(format!("{} is in use: another rtwmac daemon is running", path.display()).into());
        }
        std::fs::remove_file(path)?;
    }
    // Created 0600 (umask), then opened up to the admin group: no window where others can connect.
    let old = unsafe { libc::umask(0o177) };
    let l = UnixListener::bind(path);
    unsafe { libc::umask(old) };
    let l = l.map_err(|e| format!("bind {}: {e}", path.display()))?;
    if unsafe { libc::geteuid() } == 0 {
        let c = std::ffi::CString::new(path.as_os_str().as_encoded_bytes())?;
        if unsafe { libc::chown(c.as_ptr(), 0, ADMIN_GID) } != 0 {
            return Err(format!("chown {}: {}", path.display(), std::io::Error::last_os_error()).into());
        }
    }
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660))?;
    log(&format!("control socket {}", path.display()));
    std::thread::Builder::new().name("ctl-accept".into()).spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { continue };
            let h = handler.clone();
            let _ = std::thread::Builder::new().name("ctl-conn".into()).spawn(move || {
                let _ = handle_conn(s, h);
            });
        }
    })?;
    Ok(())
}

fn handle_conn(s: UnixStream, h: Handler) -> std::io::Result<()> {
    s.set_read_timeout(Some(Duration::from_secs(300)))?;
    let mut w = s.try_clone()?;
    let mut r = BufReader::new(s);
    loop {
        let mut line = String::new();
        if (&mut r).take(MAX_LINE as u64).read_line(&mut line)? == 0 {
            return Ok(());
        }
        let resp = match serde_json::from_str::<Value>(line.trim()) {
            Ok(v) if v.get("cmd").and_then(Value::as_str).is_some() => h(v),
            Ok(_) => err("request needs a \"cmd\""),
            Err(e) => err(format!("bad request: {e}")),
        };
        let mut out = serde_json::to_vec(&resp).unwrap_or_default();
        out.push(b'\n');
        w.write_all(&out)?;
    }
}

/// Client-side failure: daemon not reachable vs. anything else.
pub enum ClientErr {
    NotRunning,
    Other(String),
}

/// One request/response round trip.
pub fn request(path: &Path, req: &Value) -> Result<Value, ClientErr> {
    let s = match UnixStream::connect(path) {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused) => {
            return Err(ClientErr::NotRunning);
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
            return Err(ClientErr::Other(format!(
                "permission denied on {} (the socket is for the admin group; is your user an administrator?)",
                path.display()
            )));
        }
        Err(e) => return Err(ClientErr::Other(format!("{}: {e}", path.display()))),
    };
    let io = |e: std::io::Error| ClientErr::Other(format!("control socket: {e}"));
    s.set_read_timeout(Some(Duration::from_secs(120))).map_err(io)?;
    let mut w = s.try_clone().map_err(io)?;
    let mut line = serde_json::to_vec(req).map_err(|e| ClientErr::Other(e.to_string()))?;
    line.push(b'\n');
    w.write_all(&line).map_err(io)?;
    let mut resp = String::new();
    BufReader::new(s).read_line(&mut resp).map_err(io)?;
    if resp.is_empty() {
        return Err(ClientErr::Other("daemon closed the connection".into()));
    }
    serde_json::from_str(&resp).map_err(|e| ClientErr::Other(format!("bad response: {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_over_socket() {
        let path = std::env::temp_dir().join(format!("rtwmac-ctl-test-{}.sock", std::process::id()));
        serve(&path, Arc::new(|v: Value| json!({"ok": true, "echo": v["cmd"]}))).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        let r = request(&path, &json!({"cmd": "status"})).ok().unwrap();
        assert_eq!(r["echo"], "status");
        // garbage gets an error line, not a dropped connection
        let mut s = UnixStream::connect(&path).unwrap();
        s.write_all(b"not json\n{\"x\":1}\n").unwrap();
        let mut r = BufReader::new(s);
        for _ in 0..2 {
            let mut l = String::new();
            r.read_line(&mut l).unwrap();
            assert!(l.contains("\"ok\":false"), "{l}");
        }
        // a second daemon refuses to steal the socket
        assert!(serve(&path, Arc::new(|_| json!({}))).is_err());
        let _ = std::fs::remove_file(&path);
        assert!(matches!(request(&path, &json!({"cmd": "status"})), Err(ClientErr::NotRunning)));
    }
}
