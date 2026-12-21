//! Daemon configuration: `/Library/Application Support/rtwmac/config.toml`.
//!
//! ```toml
//! mode = "station"            # station | ap | repeater | off
//!
//! [[station.networks]]
//! ssid = "Home"
//! priority = 10               # higher wins; ties go to the stronger signal
//!
//! [[station.networks]]
//! ssid = "Cafe"
//! open = true                 # no passphrase
//!
//! [ap]
//! ssid = "rtwmac"
//! channel = 36
//! width = 80                  # 20 | 40 | 80 (default: 80 on 5 GHz, 20 on 2.4 GHz)
//! uplink = "en0"
//!
//! [repeater]                  # station + hotspot on the dongle at once (same channel)
//! ssid = "rtwmac"
//! uplink_ssid = "Home"         # optional: default = best known network in range
//! ```
//!
//! Passphrases are never stored here: they live in the System keychain (see keychain.rs).
//! The daemon rewrites this file when `rtwmac connect --save`, `forget`, `ap start/stop`
//! or `disconnect` change it.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::Res;

pub const DEFAULT_PATH: &str = "/Library/Application Support/rtwmac/config.toml";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Station,
    Ap,
    Repeater,
    Off,
}

impl Mode {
    pub fn as_str(self) -> &'static str {
        match self {
            Mode::Station => "station",
            Mode::Ap => "ap",
            Mode::Repeater => "repeater",
            Mode::Off => "off",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Network {
    pub ssid: String,
    #[serde(default)]
    pub priority: i32,
    #[serde(default, skip_serializing_if = "is_false")]
    pub open: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StationCfg {
    #[serde(default)]
    pub networks: Vec<Network>,
    /// Roaming between APs of the joined network (`[station.roam]`).
    #[serde(default, skip_serializing_if = "RoamCfg::is_default")]
    pub roam: RoamCfg,
    /// 40 MHz on 2.4 GHz when the AP runs HT40 and 20/40 coexistence allows it.
    #[serde(default = "yes", skip_serializing_if = "is_true")]
    pub ht40_2g: bool,
}

impl Default for StationCfg {
    fn default() -> Self {
        StationCfg { networks: Vec::new(), roam: RoamCfg::default(), ht40_2g: true }
    }
}

/// `[station.roam]`: see wifi_sta::RoamConfig. Environment overrides (for
/// `rtwmac run connect` and tests): RTWMAC_ROAM=0|1, RTWMAC_ROAM_RSSI=-70,
/// RTWMAC_ROAM_HYST=8, RTWMAC_ROAM_AVOID=aa:bb:..,.., RTWMAC_HT40_2G=0|1.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoamCfg {
    #[serde(default = "yes")]
    pub enabled: bool,
    /// Smoothed RSSI (dBm) below which the station looks for a better AP.
    #[serde(default = "default_roam_rssi")]
    pub rssi: i8,
    /// Score margin (dB) a candidate needs over the current AP.
    #[serde(default = "default_roam_hyst")]
    pub hysteresis: i32,
    /// On 2.4 GHz, look for a usable 5 GHz AP every minute.
    #[serde(default = "yes")]
    pub prefer_5ghz: bool,
    /// BSSIDs never to join (aa:bb:cc:dd:ee:ff).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub avoid: Vec<String>,
}

impl Default for RoamCfg {
    fn default() -> Self {
        RoamCfg { enabled: true, rssi: default_roam_rssi(), hysteresis: default_roam_hyst(), prefer_5ghz: true, avoid: Vec::new() }
    }
}

impl RoamCfg {
    fn is_default(&self) -> bool {
        *self == RoamCfg::default()
    }
}

fn yes() -> bool {
    true
}
fn is_true(b: &bool) -> bool {
    *b
}
fn default_roam_rssi() -> i8 {
    -70
}
fn default_roam_hyst() -> i32 {
    8
}

/// Parse "aa:bb:cc:dd:ee:ff".
pub fn parse_mac(s: &str) -> Option<[u8; 6]> {
    let v: Vec<u8> = s.trim().split(':').filter_map(|x| u8::from_str_radix(x, 16).ok()).collect();
    v.try_into().ok()
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApCfg {
    #[serde(default = "default_ssid")]
    pub ssid: String,
    #[serde(default = "default_channel")]
    pub channel: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<u32>,
    #[serde(default = "default_uplink")]
    pub uplink: String,
}

impl Default for ApCfg {
    fn default() -> Self {
        ApCfg { ssid: default_ssid(), channel: default_channel(), width: None, uplink: default_uplink() }
    }
}

/// Repeater mode: hotspot `ssid` (passphrase in the keychain as `ap:SSID`, shared with AP
/// mode) on the channel of the uplink network.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RepeaterCfg {
    #[serde(default = "default_ssid")]
    pub ssid: String,
    /// Known network to use as the uplink; None = best known network in range.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uplink_ssid: Option<String>,
}

impl Default for RepeaterCfg {
    fn default() -> Self {
        RepeaterCfg { ssid: default_ssid(), uplink_ssid: None }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub mode: Mode,
    #[serde(default)]
    pub station: StationCfg,
    #[serde(default)]
    pub ap: ApCfg,
    #[serde(default)]
    pub repeater: RepeaterCfg,
}

fn default_ssid() -> String {
    "rtwmac".into()
}
fn default_channel() -> u8 {
    36
}
fn default_uplink() -> String {
    "en0".into()
}
fn is_false(b: &bool) -> bool {
    !*b
}

impl Config {
    pub fn parse(text: &str) -> Res<Config> {
        let c: Config = toml::from_str(text)?;
        c.validate()?;
        Ok(c)
    }

    pub fn validate(&self) -> Res<()> {
        for n in &self.station.networks {
            if n.ssid.is_empty() || n.ssid.len() > 32 {
                return Err(format!("station network {:?}: SSID must be 1-32 bytes", n.ssid).into());
            }
        }
        if let Some(a) = self.station.roam.avoid.iter().find(|a| parse_mac(a).is_none()) {
            return Err(format!("station.roam.avoid: {a:?} is not a MAC address").into());
        }
        if self.ap.ssid.is_empty() || self.ap.ssid.len() > 32 {
            return Err("ap.ssid must be 1-32 bytes".into());
        }
        if self.repeater.ssid.is_empty() || self.repeater.ssid.len() > 32 {
            return Err("repeater.ssid must be 1-32 bytes".into());
        }
        if self.repeater.uplink_ssid.as_ref().is_some_and(|u| u.is_empty() || u.len() > 32 || *u == self.repeater.ssid) {
            return Err("repeater.uplink_ssid must be 1-32 bytes and differ from repeater.ssid".into());
        }
        if let Some(w) = self.ap.width {
            if ![20, 40, 80].contains(&w) {
                return Err("ap.width must be 20, 40 or 80".into());
            }
        }
        Ok(())
    }

    /// Missing file = defaults (station mode, no networks: the daemon idles).
    pub fn load(path: &Path) -> Res<Config> {
        match std::fs::read_to_string(path) {
            Ok(t) => Config::parse(&t).map_err(|e| format!("{}: {e}", path.display()).into()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(format!("{}: {e}", path.display()).into()),
        }
    }

    pub fn to_toml(&self) -> Res<String> {
        Ok(format!(
            "# rtwmac daemon configuration (rewritten by `rtwmac connect --save`, `forget`, `ap start|stop`, `disconnect`).\n\
             # Passphrases are in the System keychain (service \"rtwmac\"), not here.\n\
             # mode = station | ap | repeater | off\n\n{}",
            toml::to_string(self)?
        ))
    }

    /// Atomic replace (write temp + rename), mode 0644.
    pub fn save(&self, path: &Path) -> Res<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        let tmp: PathBuf = path.with_extension("toml.tmp");
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o644).open(&tmp)?;
        f.write_all(self.to_toml()?.as_bytes())?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }

    pub fn network(&self, ssid: &str) -> Option<&Network> {
        self.station.networks.iter().find(|n| n.ssid == ssid)
    }

    /// Add or update a known network. A new network gets a priority above every existing
    /// one, so the network you saved last is preferred.
    pub fn upsert_network(&mut self, ssid: &str, open: bool, priority: Option<i32>) {
        let top = self.station.networks.iter().map(|n| n.priority).max().map(|p| p + 1).unwrap_or(0);
        if let Some(n) = self.station.networks.iter_mut().find(|n| n.ssid == ssid) {
            n.open = open;
            if let Some(p) = priority {
                n.priority = p;
            }
        } else {
            self.station.networks.push(Network { ssid: ssid.into(), priority: priority.unwrap_or(top), open });
        }
    }

    pub fn remove_network(&mut self, ssid: &str) -> bool {
        let n = self.station.networks.len();
        self.station.networks.retain(|x| x.ssid != ssid);
        n != self.station.networks.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let c = Config::parse(
            r#"
            mode = "ap"
            [[station.networks]]
            ssid = "Home"
            priority = 10
            [[station.networks]]
            ssid = "Cafe"
            open = true
            [ap]
            ssid = "lab"
            channel = 6
            width = 20
            uplink = "en1"
            "#,
        )
        .unwrap();
        assert_eq!(c.mode, Mode::Ap);
        assert_eq!(c.station.networks.len(), 2);
        assert_eq!(c.station.networks[0].priority, 10);
        assert!(c.station.networks[1].open);
        assert_eq!(c.ap, ApCfg { ssid: "lab".into(), channel: 6, width: Some(20), uplink: "en1".into() });
    }

    #[test]
    fn empty_is_default_and_roundtrips() {
        let c = Config::parse("").unwrap();
        assert_eq!(c, Config::default());
        let mut c = c;
        c.upsert_network("A", false, None);
        c.upsert_network("B", true, None);
        assert_eq!(c.network("B").unwrap().priority, 1);
        let back = Config::parse(&c.to_toml().unwrap()).unwrap();
        assert_eq!(back, c);
        assert!(back.to_toml().unwrap().contains("ssid = \"A\""));
    }

    #[test]
    fn repeater_section() {
        let c = Config::parse("mode = \"repeater\"\n[repeater]\nssid = \"hot\"\nuplink_ssid = \"Home\"\n").unwrap();
        assert_eq!(c.mode, Mode::Repeater);
        assert_eq!(c.repeater, RepeaterCfg { ssid: "hot".into(), uplink_ssid: Some("Home".into()) });
        assert_eq!(Config::parse(&c.to_toml().unwrap()).unwrap(), c);
        assert_eq!(Config::parse("").unwrap().repeater.uplink_ssid, None);
        assert!(Config::parse("[repeater]\nssid = \"x\"\nuplink_ssid = \"x\"").is_err());
    }

    #[test]
    fn rejects_bad_values() {
        assert!(Config::parse("mode = \"monitor\"").is_err());
        assert!(Config::parse("[ap]\nwidth = 160").is_err());
        assert!(Config::parse("[[station.networks]]\nssid = \"\"").is_err());
        assert!(Config::parse("[station]\npsk = \"secret\"").is_err());
    }

    #[test]
    fn station_roam_section() {
        let c = Config::parse("[station.roam]\nrssi = -65\navoid = [\"02:00:00:00:54:0f\"]\n").unwrap();
        assert_eq!(c.station.roam.rssi, -65);
        assert!(c.station.roam.enabled && c.station.ht40_2g);
        assert_eq!(parse_mac(&c.station.roam.avoid[0]), Some([0x02, 0x00, 0x00, 0x00, 0x54, 0x0f]));
        assert!(Config::parse("[station.roam]\navoid = [\"nope\"]\n").is_err());
        // defaults are not written back
        let t = Config::default().to_toml().unwrap();
        assert!(!t.contains("roam") && !t.contains("ht40_2g"));
    }
}
