//! Sans-IO 802.11 station for rtwmac: scanning, open-system auth, association,
//! WPA2-PSK (CCMP) 4-way and group-key handshakes, CCMP data protection, and
//! 802.11 <-> Ethernet II conversion. No I/O, no hardware: see [`Station`].
//!
//! Roaming between APs of one network: background scans (802.11k neighbor
//! reports when offered), reassociation + new 4-way handshake (no 802.11r FT).
//!
//! Not supported: WPA3-SAE, 802.11w PMF (we connect to MFPC-optional APs
//! without PMF; MFPR-required APs are rejected), TKIP/WEP, FT,
//! power save (beyond PM=1 nulls around off-channel scans).

pub mod ccmp;
pub mod crypto;
pub mod data;
pub mod eapol;
pub mod frames;
pub mod ie;
pub mod parse;
pub mod reorder;
pub mod station;

pub type MacAddr = [u8; 6];

pub use parse::{Bss, ChanWidth, Security};
pub use station::{Action, PeerInfo, LinkDownReason, RoamConfig, RoamStats, RxCounters, ScanChannel, State, Station, StationConfig, TxHint, TxKind};

pub mod ap;
pub use ap::{AccessPoint, ApAction, ApConfig, ApTxHint, ClientLeaveReason, ClientStatus};
