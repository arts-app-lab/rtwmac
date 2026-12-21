//! Client for the daemon's control socket (`/var/run/rtwmac.sock`, line-delimited JSON).
//! One connection per request; every call has a timeout so a wedged daemon never hangs
//! the caller (and callers never run on the UI thread anyway).

use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{Value, json};

pub const DEFAULT_SOCKET: &str = "/var/run/rtwmac.sock";
pub const DEFAULT_LOG: &str = "/Library/Logs/rtwmac/rtwmac.log";

/// Status polls must be quick; scans can take the daemon up to 90 s.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(5);
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(100);
pub const ACTION_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Debug, PartialEq)]
pub enum ClientErr {
    /// No socket / nobody listening.
    NotRunning,
    /// The socket exists but this user may not open it (not in the admin group).
    PermissionDenied,
    Other(String),
}

impl std::fmt::Display for ClientErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientErr::NotRunning => write!(f, "the rtwmac daemon is not running"),
            ClientErr::PermissionDenied => {
                write!(f, "permission denied on the rtwmac control socket (your user must be an administrator)")
            }
            ClientErr::Other(e) => write!(f, "{e}"),
        }
    }
}

/// `$RTWMAC_SOCK` or the default path.
pub fn socket_path() -> PathBuf {
    std::env::var_os("RTWMAC_SOCK").map(PathBuf::from).unwrap_or_else(|| DEFAULT_SOCKET.into())
}

#[derive(Clone, Debug)]
pub struct Client {
    pub sock: PathBuf,
}

impl Default for Client {
    fn default() -> Self {
        Client { sock: socket_path() }
    }
}

impl Client {
    pub fn new(sock: impl Into<PathBuf>) -> Self {
        Client { sock: sock.into() }
    }

    /// One raw request/response round trip (the response may be `ok:false`).
    pub fn request(&self, req: &Value, timeout: Duration) -> Result<Value, ClientErr> {
        request(&self.sock, req, timeout)
    }

    /// Request and turn `ok:false` into `Err(Other(error))`.
    pub fn call(&self, req: &Value, timeout: Duration) -> Result<Value, ClientErr> {
        let v = self.request(req, timeout)?;
        if v["ok"] == json!(true) {
            Ok(v)
        } else {
            Err(ClientErr::Other(v["error"].as_str().unwrap_or("request failed").to_string()))
        }
    }

    pub fn status(&self) -> Result<Value, ClientErr> {
        self.call(&json!({"cmd": "status"}), STATUS_TIMEOUT)
    }

    pub fn scan(&self) -> Result<Value, ClientErr> {
        self.call(&json!({"cmd": "scan"}), SCAN_TIMEOUT)
    }

    /// Connect and save. `Ok(Connect::NeedPsk)` when the daemon has no passphrase stored
    /// and none was given.
    pub fn connect(&self, ssid: &str, psk: Option<&str>, open: bool) -> Result<Connect, ClientErr> {
        let v = self.request(&connect_request(ssid, psk, open), ACTION_TIMEOUT)?;
        if v["ok"] == json!(true) {
            Ok(Connect::Started)
        } else if v["need_psk"] == json!(true) {
            Ok(Connect::NeedPsk)
        } else {
            Err(ClientErr::Other(v["error"].as_str().unwrap_or("connect failed").to_string()))
        }
    }

    pub fn disconnect(&self) -> Result<Value, ClientErr> {
        self.call(&json!({"cmd": "disconnect"}), ACTION_TIMEOUT)
    }

    pub fn forget(&self, ssid: &str) -> Result<Value, ClientErr> {
        self.call(&json!({"cmd": "forget", "ssid": ssid}), ACTION_TIMEOUT)
    }

    /// Start the hotspot with the saved settings; returns (ssid, psk).
    pub fn ap_start(&self) -> Result<(String, String), ClientErr> {
        let v = self.call(&json!({"cmd": "ap_start"}), ACTION_TIMEOUT)?;
        Ok((v["ssid"].as_str().unwrap_or_default().to_string(), v["psk"].as_str().unwrap_or_default().to_string()))
    }

    pub fn ap_stop(&self) -> Result<Value, ClientErr> {
        self.call(&json!({"cmd": "ap_stop"}), ACTION_TIMEOUT)
    }

    /// `where`: first | last | above-wifi | below-wifi.
    pub fn priority(&self, where_: &str) -> Result<Value, ClientErr> {
        self.call(&json!({"cmd": "priority", "where": where_}), ACTION_TIMEOUT)
    }

    /// The running hotspot's passphrase, if the daemon exposes it. The daemon's protocol
    /// has no such command yet (only `ap_start` returns the passphrase, and it restarts the
    /// AP), so this asks for a forward-compatible `ap_info` and returns None on error.
    pub fn ap_info(&self) -> Option<(String, String)> {
        let v = self.call(&json!({"cmd": "ap_info"}), STATUS_TIMEOUT).ok()?;
        let psk = v["psk"].as_str()?.to_string();
        Some((v["ssid"].as_str().unwrap_or_default().to_string(), psk))
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Connect {
    Started,
    NeedPsk,
}

pub fn connect_request(ssid: &str, psk: Option<&str>, open: bool) -> Value {
    let mut req = json!({"cmd": "connect", "ssid": ssid, "save": true});
    if open {
        req["open"] = json!(true);
    }
    if let Some(p) = psk {
        req["psk"] = json!(p);
    }
    req
}

pub fn request(path: &Path, req: &Value, timeout: Duration) -> Result<Value, ClientErr> {
    let s = match UnixStream::connect(path) {
        Ok(s) => s,
        Err(e) if matches!(e.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused) => {
            return Err(ClientErr::NotRunning);
        }
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => return Err(ClientErr::PermissionDenied),
        Err(e) => return Err(ClientErr::Other(format!("{}: {e}", path.display()))),
    };
    let io = |e: std::io::Error| ClientErr::Other(format!("control socket: {e}"));
    s.set_read_timeout(Some(timeout)).map_err(io)?;
    s.set_write_timeout(Some(timeout)).map_err(io)?;
    let mut w = s.try_clone().map_err(io)?;
    let mut line = serde_json::to_vec(req).map_err(|e| ClientErr::Other(e.to_string()))?;
    line.push(b'\n');
    w.write_all(&line).map_err(io)?;
    let mut resp = String::new();
    BufReader::new(s).read_line(&mut resp).map_err(|e| match e.kind() {
        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut => ClientErr::Other("the daemon did not answer in time".into()),
        _ => io(e),
    })?;
    if resp.is_empty() {
        return Err(ClientErr::Other("daemon closed the connection".into()));
    }
    serde_json::from_str(&resp).map_err(|e| ClientErr::Other(format!("bad response: {e}")))
}

/// Hotspot/station passphrase rule the daemon enforces: 8-63 bytes, or 64 hex digits.
pub fn valid_psk(p: &str) -> bool {
    let b = p.as_bytes();
    (8..=63).contains(&b.len()) || (b.len() == 64 && b.iter().all(u8::is_ascii_hexdigit))
}
