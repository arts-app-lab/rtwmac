//! Passphrases in the System keychain, service "rtwmac", account = SSID (station networks)
//! or "ap:SSID" (the access point's own passphrase).
//!
//! We go through Apple's `/usr/bin/security` rather than SecItem from our own binary on
//! purpose: a legacy (file-based) keychain item's ACL names the application that created
//! it, and an unsigned `rtwmac` gets a new code hash on every rebuild, so items it created
//! would need an interactive confirmation (impossible for a daemon) after each upgrade.
//! Items created by `security` are readable by `security`, whose identity never changes.
//! Writes go over stdin (`security -i`, password hex-encoded with -X) so the passphrase
//! never appears in a process's argv.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::Res;

pub const SYSTEM: &str = "/Library/Keychains/System.keychain";
pub const SERVICE: &str = "rtwmac";
const SECURITY: &str = "/usr/bin/security";

#[derive(Clone, Debug)]
pub struct Keychain {
    path: PathBuf,
}

pub fn ap_account(ssid: &str) -> String {
    format!("ap:{ssid}")
}

/// Quote for `security -i`'s command-line parser.
fn quote(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        if c == '"' || c == '\\' {
            o.push('\\');
        }
        o.push(c);
    }
    o.push('"');
    o
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Keychain {
    pub fn new(path: Option<&Path>) -> Keychain {
        Keychain { path: path.map(Path::to_path_buf).unwrap_or_else(|| SYSTEM.into()) }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// The passphrase stored for `account`, None if there is none.
    pub fn get(&self, account: &str) -> Res<Option<Vec<u8>>> {
        let out = Command::new(SECURITY)
            .args(["find-generic-password", "-s", SERVICE, "-a", account, "-w"])
            .arg(&self.path)
            .stdin(Stdio::null())
            .output()?;
        if out.status.code() == Some(44) {
            return Ok(None); // errSecItemNotFound
        }
        if !out.status.success() {
            return Err(format!("keychain read {account:?}: {}", String::from_utf8_lossy(&out.stderr).trim()).into());
        }
        let mut p = out.stdout;
        while p.last().is_some_and(|c| *c == b'\n') {
            p.pop();
        }
        Ok(Some(p))
    }

    /// Store (or replace) the passphrase for `account`.
    pub fn set(&self, account: &str, secret: &[u8]) -> Res<()> {
        let cmd = format!(
            "add-generic-password -U -s {SERVICE} -a {} -l {} -D {} -X {} {}\n",
            quote(account),
            quote(&format!("rtwmac: {account}")),
            quote("Wi-Fi passphrase (rtwmac)"),
            hex(secret),
            quote(&self.path.to_string_lossy()),
        );
        let mut child = Command::new(SECURITY)
            .arg("-i")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        child.stdin.take().unwrap().write_all(cmd.as_bytes())?;
        let out = child.wait_with_output()?;
        // `security -i` exits 0 even when the command failed: verify by reading back.
        if self.get(account)?.as_deref() != Some(secret) {
            return Err(format!(
                "keychain write {account:?} to {} failed: {}",
                self.path.display(),
                String::from_utf8_lossy(&out.stderr).trim()
            )
            .into());
        }
        Ok(())
    }

    /// Delete the item; Ok(false) if there was none.
    pub fn delete(&self, account: &str) -> Res<bool> {
        let out = Command::new(SECURITY)
            .args(["delete-generic-password", "-s", SERVICE, "-a", account])
            .arg(&self.path)
            .stdin(Stdio::null())
            .output()?;
        match out.status.code() {
            Some(0) => Ok(true),
            Some(44) => Ok(false),
            _ => Err(format!("keychain delete {account:?}: {}", String::from_utf8_lossy(&out.stderr).trim()).into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quoting() {
        assert_eq!(quote(r#"a "b" \c"#), r#""a \"b\" \\c""#);
        assert_eq!(hex(b"AZ"), "415a");
    }

    /// Round trip through a throwaway file keychain (no System keychain, no root).
    #[test]
    fn roundtrip_temp_keychain() {
        let path = std::env::temp_dir().join(format!("rtwmac-test-{}.keychain-db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let ok = Command::new(SECURITY).args(["create-keychain", "-p", "t"]).arg(&path).output().map(|o| o.status.success());
        if ok.ok() != Some(true) {
            eprintln!("skipping: cannot create a keychain here");
            return;
        }
        let _ = Command::new(SECURITY).args(["unlock-keychain", "-p", "t"]).arg(&path).status();
        let kc = Keychain::new(Some(&path));
        let acct = "we\"ird ssid";
        assert_eq!(kc.get(acct).unwrap(), None);
        kc.set(acct, b"p@ss \"w;rd\\").unwrap();
        assert_eq!(kc.get(acct).unwrap().as_deref(), Some(&b"p@ss \"w;rd\\"[..]));
        kc.set(acct, b"second-one").unwrap();
        assert_eq!(kc.get(acct).unwrap().as_deref(), Some(&b"second-one"[..]));
        assert!(kc.delete(acct).unwrap());
        assert!(!kc.delete(acct).unwrap());
        let _ = Command::new(SECURITY).args(["delete-keychain"]).arg(&path).status();
    }
}
