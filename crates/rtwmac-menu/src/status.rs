//! The daemon's `status` / `scan` answers, parsed leniently: every field is optional so a
//! newer or older daemon never breaks the menu.

use serde::Deserialize;
use serde_json::Value;

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Status {
    /// Desired mode: station | ap | off.
    pub mode: String,
    pub phase: String,
    pub dongle: bool,
    pub running: Option<Running>,
    pub last_error: Option<String>,
    /// SSID of a one-off `connect` that overrides the priority list.
    pub target: Option<String>,
    pub known: Vec<Known>,
    pub ap_config: Option<ApConfig>,
    pub log: Option<String>,
    pub no_net: bool,
    pub station: Option<Station>,
    pub service: Option<Service>,
    pub ap: Option<Ap>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Running {
    pub mode: String,
    pub ssid: String,
    pub running_s: u64,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Known {
    pub ssid: String,
    pub priority: i64,
    pub open: bool,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApConfig {
    pub ssid: String,
    pub channel: u8,
    pub width: Option<u32>,
    pub uplink: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Station {
    pub ssid: String,
    pub state: String,
    pub link_up: bool,
    pub bssid: Option<String>,
    pub channel: Option<u8>,
    pub width_mhz: Option<u32>,
    pub rssi_dbm: Option<i32>,
    pub tx_rate: Option<String>,
    pub iface: Option<String>,
    pub ip: Option<String>,
    pub link_up_s: Option<u64>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Service {
    pub name: Option<String>,
    pub iface: Option<String>,
    pub link_active: Option<bool>,
    pub ipv4: Vec<String>,
    pub router: Option<String>,
    pub primary_v4: bool,
    /// "above-wifi" | "below-wifi" (daemon's position of the service vs built-in Wi-Fi).
    pub order: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Ap {
    pub ssid: String,
    pub channel: u8,
    pub width_mhz: u32,
    pub bssid: String,
    pub iface: Option<String>,
    pub uplink: Option<String>,
    pub clients: Vec<ApClient>,
    pub leases: Vec<ApLease>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApClient {
    pub mac: String,
    pub aid: u16,
    pub joined: bool,
    pub power_save: bool,
    pub rssi_dbm: i32,
    pub tx_rate: Option<String>,
    pub ip: Option<String>,
    pub hostname: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct ApLease {
    pub mac: String,
    pub ip: String,
    pub hostname: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct ScanEntry {
    pub bssid: String,
    pub ssid: String,
    pub channel: u8,
    pub rssi: i32,
    /// Debug name of wifi_sta::Security: Open, Wep, Wpa1, Wpa2Psk, Wpa3Sae,
    /// Wpa2Wpa3Transition, Enterprise.
    pub security: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
#[serde(default)]
pub struct Scan {
    pub networks: Vec<ScanEntry>,
    pub cached: bool,
    pub age_s: u64,
}

impl Status {
    pub fn parse(v: &Value) -> Status {
        serde_json::from_value(v.clone()).unwrap_or_default()
    }

    pub fn running_mode(&self) -> Option<&str> {
        self.running.as_ref().map(|r| r.mode.as_str())
    }

    pub fn is_known(&self, ssid: &str) -> bool {
        self.known.iter().any(|k| k.ssid == ssid)
    }
}

impl Scan {
    pub fn parse(v: &Value) -> Scan {
        serde_json::from_value(v.clone()).unwrap_or_default()
    }
}
