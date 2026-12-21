// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
// Copyright(c) 2024  Realtek Corporation
//
//! Userspace driver for Realtek RTL8821AU / RTL8811AU USB Wi-Fi adapters.
//!
//! A port of the Linux rtw88 driver (rtw88_8821au) on top of `nusb`.
//! See docs/ARCHITECTURE.md for the contract.

#[allow(dead_code)]
mod calib;
mod dig;
mod efuse;
mod fw;
mod hal;
mod led;
mod mac;
#[allow(dead_code)]
mod phy;
mod port;
mod power;
mod ra;
mod recover;
mod regs;
#[allow(dead_code)]
mod rx;
mod tables;
#[allow(dead_code)]
mod tables_types;
mod tx;
#[allow(dead_code)]
mod usb;

use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nusb::MaybeFuture;
use nusb::descriptors::TransferType;
use nusb::transfer::{Buffer, Bulk, In, Out};

pub use fw::FwVersion;
pub use hal::Band;
pub use port::ap_address;
pub use recover::{HubPort, hub_port};

use hal::Hal;
use regs::*;

/// USB ids handled by rtw88_8821au (rtw8821au.c).
pub const USB_IDS: &[(u16, u16)] = &[
    (0x0bda, 0x0811),
    (0x0bda, 0x0820),
    (0x0bda, 0x0821),
    (0x0bda, 0x8822),
    (0x0bda, 0x0823),
    (0x0bda, 0xa811),
    (0x0411, 0x0242),
    (0x0411, 0x029b),
    (0x04bb, 0x0953),
    (0x056e, 0x4007),
    (0x056e, 0x400e),
    (0x056e, 0x400f),
    (0x0846, 0x9052),
    (0x0e66, 0x0023),
    (0x2001, 0x3314),
    (0x2001, 0x3318),
    (0x2019, 0xab32),
    (0x20f4, 0x804b),
    (0x2357, 0x011e),
    (0x2357, 0x011f),
    (0x2357, 0x0120),
    (0x3823, 0x6249),
    (0x7392, 0xa811),
    (0x7392, 0xa812),
    (0x7392, 0xa813),
    (0x7392, 0xb611),
];

#[derive(Debug)]
pub enum Error {
    NotFound,
    Usb(String),
    Hw(String),
    Firmware(String),
    InvalidArgument(String),
    Disconnected,
    /// The adapter does not answer control transfers, even after the recovery steps.
    Wedged(String),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::NotFound => write!(f, "no RTL8821AU/8811AU adapter found"),
            Error::Usb(s) => write!(f, "usb: {s}"),
            Error::Hw(s) => write!(f, "hardware: {s}"),
            Error::Firmware(s) => write!(f, "firmware: {s}"),
            Error::InvalidArgument(s) => write!(f, "invalid argument: {s}"),
            Error::Disconnected => write!(f, "device disconnected"),
            Error::Wedged(s) => write!(f, "adapter wedged: {s}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<nusb::Error> for Error {
    fn from(e: nusb::Error) -> Self {
        Error::Usb(e.to_string())
    }
}

pub type Result<T> = std::result::Result<T, Error>;

/// PHY rate (maps to the chip's DESC_RATE index). 1 spatial stream only.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Rate {
    Cck1,
    Cck2,
    Cck5_5,
    Cck11,
    Ofdm6,
    Ofdm9,
    Ofdm12,
    Ofdm18,
    Ofdm24,
    Ofdm36,
    Ofdm48,
    Ofdm54,
    /// HT MCS index (0..=31 as reported; TX supports 0..=7).
    Mcs(u8),
    /// VHT 1SS MCS 0..=9 (RX may also report higher NSS as Other).
    Vht1ss(u8),
    /// Any other DESC_RATE index (e.g. VHT 2SS+ seen on RX).
    Other(u8),
    /// TX only: let the firmware's rate adaptation pick the rate for the
    /// associated peer (see `Device::set_peer`). Only honoured for unicast data
    /// frames to the peer; anything else falls back to the lowest basic rate.
    Auto,
}

impl Rate {
    pub fn to_desc(self) -> u8 {
        match self {
            Rate::Cck1 => 0x00,
            Rate::Cck2 => 0x01,
            Rate::Cck5_5 => 0x02,
            Rate::Cck11 => 0x03,
            Rate::Ofdm6 => 0x04,
            Rate::Ofdm9 => 0x05,
            Rate::Ofdm12 => 0x06,
            Rate::Ofdm18 => 0x07,
            Rate::Ofdm24 => 0x08,
            Rate::Ofdm36 => 0x09,
            Rate::Ofdm48 => 0x0a,
            Rate::Ofdm54 => 0x0b,
            Rate::Mcs(m) => 0x0c + m.min(31),
            Rate::Vht1ss(m) => 0x2c + m.min(9),
            Rate::Other(d) => d,
            Rate::Auto => 0x04,
        }
    }

    pub fn from_desc(d: u8) -> Rate {
        match d {
            0x00 => Rate::Cck1,
            0x01 => Rate::Cck2,
            0x02 => Rate::Cck5_5,
            0x03 => Rate::Cck11,
            0x04 => Rate::Ofdm6,
            0x05 => Rate::Ofdm9,
            0x06 => Rate::Ofdm12,
            0x07 => Rate::Ofdm18,
            0x08 => Rate::Ofdm24,
            0x09 => Rate::Ofdm36,
            0x0a => Rate::Ofdm48,
            0x0b => Rate::Ofdm54,
            0x0c..=0x2b => Rate::Mcs(d - 0x0c),
            0x2c..=0x35 => Rate::Vht1ss(d - 0x2c),
            _ => Rate::Other(d),
        }
    }

    pub fn is_cck(self) -> bool {
        self != Rate::Auto && self.to_desc() <= 0x03
    }

    /// Lowest basic rate for a channel: 1 Mb/s CCK on 2.4 GHz, 6 Mb/s on 5 GHz.
    pub fn lowest_for_channel(ch: u8) -> Rate {
        if ch <= 14 { Rate::Cck1 } else { Rate::Ofdm6 }
    }
}

/// Channel / PPDU bandwidth.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bandwidth {
    #[default]
    Bw20,
    Bw40,
    Bw80,
}

impl Bandwidth {
    fn from_code(c: u8) -> Bandwidth {
        match c {
            1 => Bandwidth::Bw40,
            2 | 3 => Bandwidth::Bw80,
            _ => Bandwidth::Bw20,
        }
    }
    pub fn mhz(self) -> u32 {
        match self {
            Bandwidth::Bw20 => 20,
            Bandwidth::Bw40 => 40,
            Bandwidth::Bw80 => 80,
        }
    }
}

/// Center channel and RTW_SC_20_* primary index for `primary` in a `bw`-wide
/// channel centered on `center` (rtw_get_channel_params with the BSS's
/// secondary offset). 2.4 GHz 40 MHz: center = primary + 2 (HT40+, secondary
/// above) or primary - 2 (HT40-), within channels 1-13. 5 GHz uses the fixed
/// blocks; a `center` that disagrees with them is rejected. `None` = default.
pub fn channel_params_center(primary: u8, bw: Bandwidth, center: Option<u8>) -> Result<(u8, u8)> {
    let Some(c) = center.filter(|&c| c != primary || bw == Bandwidth::Bw20) else {
        return channel_params(primary, bw);
    };
    let bad = || Error::InvalidArgument(format!("channel {primary} cannot use {} MHz around {c}", bw.mhz()));
    if primary <= 14 && bw == Bandwidth::Bw40 {
        if !(3..=11).contains(&c) || primary.abs_diff(c) != 2 {
            return Err(bad());
        }
        return Ok((c, if primary > c { phy::SC_20_UPPER } else { phy::SC_20_LOWER }));
    }
    let p = channel_params(primary, bw)?;
    if p.0 != c {
        return Err(bad());
    }
    Ok(p)
}

fn rfk_key(center: u8, bw: Bandwidth) -> u16 {
    0x8000 | (center as u16) << 4 | bw as u16
}

/// Channel switch options for [`Device::set_channel_opts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ChanOpts {
    /// Center channel of a 40/80 MHz channel (needed for 2.4 GHz 40 MHz:
    /// primary +/- 2); None = the default for `primary` (5 GHz blocks,
    /// 2.4 GHz HT40+ for ch <= 7, else HT40-).
    pub center: Option<u8>,
    /// Scan visit (rtw88 RTW_FLAG_SCANNING): no RF calibration for it, no
    /// rate-adaptation refresh, IGI at max coverage, and beacons / probe
    /// responses of other BSSs pass the RX filter. The next switch with
    /// `scan = false` undoes all of that; it recalibrates only if the
    /// channel differs from the last calibrated one.
    pub scan: bool,
}

/// Center channel and RTW_SC_20_* primary index for a primary channel and
/// width (rtw_get_channel_params + rtw_update_channel, with the standard
/// 5 GHz 40/80 MHz blocks; on 2.4 GHz 40 MHz is HT40+ for ch <= 7, else HT40-).
pub fn channel_params(primary: u8, bw: Bandwidth) -> Result<(u8, u8)> {
    let bad = || Error::InvalidArgument(format!("channel {primary} cannot use {} MHz", bw.mhz()));
    let is5 = primary > 14;
    let center = match (bw, is5) {
        (Bandwidth::Bw20, _) => return Ok((primary, phy::SC_DONT_CARE)),
        (Bandwidth::Bw40, false) => {
            if primary <= 7 { primary + 2 } else if primary >= 5 { primary - 2 } else { return Err(bad()) }
        }
        (Bandwidth::Bw80, false) => return Err(bad()),
        (_, true) => {
            let base = match primary {
                36..=64 | 100..=144 => 36,
                149..=161 => 149,
                _ => return Err(bad()),
            };
            if (primary - base) % 4 != 0 {
                return Err(bad());
            }
            let idx = (primary - base) / 4;
            if bw == Bandwidth::Bw40 {
                if idx % 2 == 0 { primary + 2 } else { primary - 2 }
            } else {
                primary - (idx % 4) * 4 + 6
            }
        }
    };
    if is5 && !matches!(center, 38..=142 | 151..=175) {
        return Err(bad());
    }
    let idx = match bw {
        Bandwidth::Bw40 => {
            if primary > center { phy::SC_20_UPPER } else { phy::SC_20_LOWER }
        }
        _ => match primary as i16 - center as i16 {
            2 => phy::SC_20_UPPER,
            6 => phy::SC_20_UPMOST,
            -2 => phy::SC_20_LOWER,
            _ => phy::SC_20_LOWEST,
        },
    };
    Ok((center, idx))
}

/// Capabilities of the associated AP, used for firmware rate adaptation.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PeerCaps {
    pub bssid: [u8; 6],
    pub aid: u16,
    /// Operating width of the BSS for this station (from HT/VHT operation).
    pub bw: Bandwidth,
    /// Supported + extended supported rates, 500 kb/s units (basic bit 0x80 ignored).
    pub legacy_rates: Vec<u8>,
    pub ht: bool,
    /// HT RX MCS bitmap byte 0 (MCS 0-7).
    pub ht_mcs_mask: u8,
    pub vht: bool,
    /// Highest VHT MCS for 1 spatial stream from the VHT RX MCS map (7, 8 or 9).
    pub vht_max_mcs_1ss: Option<u8>,
    pub sgi20: bool,
    pub sgi40: bool,
    pub sgi80: bool,
    /// HT A-MPDU parameters: max length exponent (0-3) and min MPDU start spacing (0-7).
    pub ampdu_factor: u8,
    pub ampdu_density: u8,
    /// The peer decodes LDPC (VHT RXLDPC / HT LDPC coding): rate adaptation and data
    /// frames use LDPC (rtw88 ldpc_en; worth ~2 dB, i.e. a higher MCS at the same RSSI).
    pub ldpc: bool,
}

/// Per-peer rate adaptation state.
#[derive(Clone, Copy, Debug, Default)]
pub struct PeerStats {
    /// Rate the firmware's rate adaptation currently uses for this peer.
    pub tx_rate: Option<Rate>,
    pub tx_sgi: bool,
    pub tx_bw: Bandwidth,
    /// Average RSSI (0-100, ~dBm + 100) of frames from this peer.
    pub rssi: u8,
}

/// Debug counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub rx_frames: u64,
    pub rx_dropped: u64,
    pub rx_c2h: u64,
    /// Frames with a CRC error (still delivered, fcs_ok = false).
    pub rx_crc_errors: u64,
    /// Failed bulk-IN transfers.
    pub usb_rx_errors: u64,
    /// Completed bulk-IN transfers (rx_frames / rx_transfers = USB RX aggregation factor).
    pub rx_transfers: u64,
    pub tx_frames: u64,
    pub tx_errors: u64,
    /// Bulk-OUT transfers carrying TX frames (tx_frames / tx_transfers = USB aggregation factor).
    pub tx_transfers: u64,
    /// C2H RA reports received from the firmware.
    pub ra_reports: u64,
    /// Rate the firmware's rate adaptation currently uses for the peer.
    pub last_tx_rate: Option<Rate>,
    pub last_tx_sgi: bool,
    pub last_tx_bw: Bandwidth,
    /// Average RSSI (0-100, ~dBm + 100) of frames from the peer.
    pub peer_rssi: u8,
}

#[derive(Clone, Copy, Debug)]
pub struct TxOpts {
    /// Fixed rate, or `Rate::Auto` for firmware rate adaptation (data frames to the peer).
    pub rate: Rate,
    /// Not yet honoured by the descriptor (see crate docs); broadcast/multicast
    /// frames are never acknowledged anyway.
    pub no_ack: bool,
    /// Not yet honoured; the chip uses REG_RETRY_LIMIT (0x30 short/long).
    pub retries: u8,
    /// QoS data frame of a TID with an established TX block-ack session: let the
    /// hardware aggregate it (AGG_EN, MAX_AGG_NUM, AMPDU_DEN from `PeerCaps`).
    /// Only honoured together with `Rate::Auto` and a peer set. The TID is taken
    /// from the frame's QoS control field.
    pub ampdu: bool,
}

impl Default for TxOpts {
    fn default() -> Self {
        TxOpts { rate: Rate::Cck1, no_ack: false, retries: 0, ampdu: false }
    }
}

#[derive(Clone, Debug)]
pub struct RxFrame {
    /// 802.11 frame (header + body), FCS stripped.
    pub data: Vec<u8>,
    pub rssi_dbm: i8,
    pub channel: u8,
    pub rate: Rate,
    pub fcs_ok: bool,
    /// PPDU bandwidth from the RX descriptor.
    pub bw: Bandwidth,
}

const RX_TRANSFER_SIZE: usize = 32768;
const RX_TRANSFERS: usize = 8;
const TX_IN_FLIGHT: usize = 8;
const RX_QUEUE_DEPTH: usize = 8192;

/// RTW_USB_MAX_XMITBUF_SZ: largest aggregated bulk-OUT transfer.
const TX_AGG_MAX_BYTES: usize = 20 * 1024;
/// Packets per aggregated transfer (chip usb_tx_agg_desc_num, programmed in
/// REG_DWBCN0_CTRL / REG_DWBCN1_CTRL at init).
const TX_AGG_MAX_FRAMES: u8 = hal::USB_TX_AGG_DESC_NUM as u8;

struct TxEp {
    ep: nusb::Endpoint<Bulk, Out>,
    health: Arc<usb::UsbHealth>,
    free: Vec<Buffer>,
    /// Bulk transfer being filled (rtw_usb_tx_agg_skb), not yet submitted.
    agg: Option<Buffer>,
    agg_n: u8,
    /// Bulk-OUT data transfers submitted (debug).
    transfers: u64,
}

impl TxEp {
    fn reap(&mut self, block_until_below: usize) -> Result<()> {
        while self.ep.pending() > 0 {
            let timeout = if self.ep.pending() >= block_until_below { Duration::from_secs(2) } else { Duration::ZERO };
            match self.ep.wait_next_complete(timeout) {
                Some(c) => {
                    if let Err(e) = c.status {
                        if matches!(e, nusb::transfer::TransferError::Disconnected) {
                            self.health.gone.store(true, Ordering::Relaxed);
                        } else {
                            eprintln!("rtw-usb: tx transfer failed: {e:?}");
                        }
                    }
                    let mut b = c.buffer;
                    b.clear();
                    if self.free.len() < TX_IN_FLIGHT * 2 && b.capacity() >= TX_AGG_MAX_BYTES {
                        self.free.push(b);
                    }
                }
                None => {
                    if self.health.gone.load(Ordering::Relaxed) {
                        return Err(Error::Disconnected);
                    }
                    if self.ep.pending() >= block_until_below {
                        return Err(Error::Usb("tx endpoint stalled".into()));
                    }
                    break;
                }
            }
        }
        Ok(())
    }

    /// Append one TX descriptor + frame to the transfer being built
    /// (rtw_usb_tx_agg_skb: packets 8-byte aligned, at most TX_AGG_MAX_FRAMES
    /// and TX_AGG_MAX_BYTES per transfer). Submits the current transfer first
    /// when the frame does not fit.
    fn push(&mut self, p: &tx::TxDescParams, frame: &[u8]) -> Result<()> {
        let len = tx::TX_DESC_SIZE + frame.len();
        if let Some(b) = &self.agg {
            if b.len().next_multiple_of(8) + len > TX_AGG_MAX_BYTES || self.agg_n >= TX_AGG_MAX_FRAMES {
                self.submit();
            }
        }
        if self.agg.is_none() {
            self.reap(TX_IN_FLIGHT)?;
            let mut b = match self.free.pop() {
                Some(b) => b,
                None => Buffer::new(TX_AGG_MAX_BYTES),
            };
            b.clear();
            self.agg = Some(b);
            self.agg_n = 0;
        }
        let b = self.agg.as_mut().unwrap();
        let pad = b.len().next_multiple_of(8) - b.len();
        if pad > 0 {
            b.extend_fill(pad, 0);
        }
        p.write(b.extend_fill(tx::TX_DESC_SIZE, 0));
        b.extend_from_slice(frame);
        self.agg_n += 1;
        Ok(())
    }

    /// Submit the transfer being built, if any (DMA_TXAGG_NUM + checksum in
    /// the first descriptor when it holds more than one packet; zero-length
    /// packet when the length is a multiple of the max packet size, as
    /// URB_ZERO_PACKET does).
    fn submit(&mut self) {
        let Some(mut b) = self.agg.take() else { return };
        if self.agg_n > 1 {
            tx::set_dma_agg_num(&mut b[..tx::TX_DESC_SIZE], self.agg_n);
        }
        self.agg_n = 0;
        self.transfers += 1;
        let zlp = b.len() % self.ep.max_packet_size() == 0;
        self.ep.submit(b);
        if zlp {
            self.ep.submit(Buffer::new(0));
        }
    }
}

/// Firmware mac_ids we hand out (station mode uses 0 for the AP; AP mode uses the AID).
pub const MAX_MAC_ID: usize = 32;

struct PeerState {
    mac_id: u8,
    caps: PeerCaps,
    ra: ra::RaParams,
    rssi_level: u8,
}

/// State shared with the RX and watchdog threads.
struct Shared {
    channel: AtomicU8,
    /// Current channel bandwidth (Bandwidth as u8).
    bw: AtomicU8,
    /// Registered peers (station mode: the AP as mac_id 0; AP mode: clients by AID).
    peers: Mutex<Vec<PeerState>>,
    /// (address, mac_id) of registered peers, for RSSI tracking in the RX thread.
    peer_addrs: Mutex<Vec<([u8; 6], u8)>>,
    /// EWMA of peer RSSI (0-100) scaled by 16, per mac_id.
    peer_rssi_x16: [AtomicU64; MAX_MAC_ID],
    /// bitmask of TIDs with an A-MPDU (BA) session
    ampdu_tids: AtomicU8,
    rx_frames: AtomicU64,
    rx_dropped: AtomicU64,
    rx_c2h: AtomicU64,
    rx_crc: AtomicU64,
    usb_rx_errors: AtomicU64,
    rx_transfers: AtomicU64,
    tx_frames: AtomicU64,
    tx_errors: AtomicU64,
    ra_reports: AtomicU64,
    /// rtwdev->need_rfk: RF calibration pending since the last channel switch
    need_rfk: AtomicBool,
    /// (center << 4 | bw) | 0x8000 of the last RF calibration, 0 = none.
    rfk_at: AtomicU16,
    /// The BSSID beacon filter (RCR CBSSID_BCN) is lifted for a scan visit.
    scan_relaxed: AtomicBool,
    /// last RA report per mac_id: rate | sgi << 7 | bw << 8 | valid << 15
    last_ra: [AtomicU64; MAX_MAC_ID],
    rx_notify: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// ms since `epoch` of the last completed bulk-IN transfer (0 = none yet)
    last_rx_ms: AtomicU64,
    epoch: Instant,
}

/// See [`Device::rf_status`].
#[derive(Clone, Debug)]
pub struct RfStatus {
    pub iqk: Option<String>,
    pub thermal: u8,
    pub thermal_avg: u8,
    pub thermal_efuse: u8,
    pub delta_power_index: i8,
    pub igi: u8,
    pub fa_ofdm: u32,
    pub fa_cck: u32,
    pub cca: u32,
    pub ofdm_ok: u32,
    pub ofdm_err: u32,
    /// (rate, efuse base, by-rate offset, regulatory limit, final index written)
    pub tx_power: Vec<(Rate, u8, i8, i8, u8)>,
    /// BT coexistence: BT_FUNC_EN at power-on (what rtw88xxa uses), the efuse
    /// board option (rf_board_option & 0xe0 == 0x20) and its raw bytes.
    pub btcoex: bool,
    pub btcoex_board: bool,
    pub rf_board_option: u8,
    pub bt_setting: u8,
}

pub struct Device {
    hal: Arc<Mutex<Hal>>,
    health: Arc<usb::UsbHealth>,
    /// The chip is powered on (set before init's power-on, cleared by power_off).
    powered: Arc<AtomicBool>,
    iface: nusb::Interface,
    in_ep: u8,
    tx_eps: Vec<Mutex<TxEp>>,
    /// qsel -> index in tx_eps
    qsel_ep: [Option<usize>; 20],
    sh: Arc<Shared>,
    rx: Mutex<Option<Receiver<RxFrame>>>,
    rx_thread: Option<JoinHandle<()>>,
    wd_thread: Option<JoinHandle<()>>,
    stop: Arc<AtomicBool>,
    fw_version: Option<FwVersion>,
    mac: [u8; 6],
    ap: AtomicBool,
    /// Concurrent station (port 1) + AP (port 0) state, see port.rs.
    ports: port::Ports,
}

fn dma_mapping_to_ep(m: u8) -> usize {
    match m {
        hal::DMA_MAPPING_HIGH => 0,
        hal::DMA_MAPPING_NORMAL => 1,
        hal::DMA_MAPPING_LOW => 2,
        _ => 3,
    }
}

impl Device {
    /// Open the first supported adapter and read its efuse.
    pub fn open() -> Result<Self> {
        let info = nusb::list_devices()
            .wait()?
            .find(|d| USB_IDS.contains(&(d.vendor_id(), d.product_id())))
            .ok_or(Error::NotFound)?;
        let high_speed = !matches!(info.speed(), Some(nusb::Speed::Full) | Some(nusb::Speed::Low));
        let dev = recover::open_healthy(info)?;

        // rtw_usb_parse: first interface, bulk in / bulk outs in descriptor order
        let cfg = dev.active_configuration().map_err(|e| Error::Usb(e.to_string()))?;
        let intf_desc = cfg
            .interface_alt_settings()
            .next()
            .ok_or_else(|| Error::Usb("no interface".into()))?;
        let intf_num = intf_desc.interface_number();
        let mut in_ep = None;
        let mut out_eps = Vec::new();
        for ep in intf_desc.endpoints() {
            if ep.transfer_type() != TransferType::Bulk {
                continue;
            }
            if ep.address() & 0x80 != 0 {
                in_ep.get_or_insert(ep.address());
            } else if out_eps.len() < 4 {
                out_eps.push(ep.address());
            }
        }
        let in_ep = in_ep.ok_or_else(|| Error::Usb("no bulk-in endpoint".into()))?;
        if out_eps.is_empty() || out_eps.len() < 2 {
            return Err(Error::Usb(format!("unsupported bulk-out count {}", out_eps.len())));
        }
        drop(cfg);
        let iface = dev.claim_interface(intf_num).wait()?;

        let usb = usb::Usb::new(dev);
        let health = usb.health.clone();
        let hal = Hal::probe(usb, out_eps.len() as u8, high_speed)?;

        let rq = hal.rqpn();
        let mut qsel_ep = [None; 20];
        let n = out_eps.len();
        let map = |m: u8| {
            let e = dma_mapping_to_ep(m);
            if e < n { Some(e) } else { None }
        };
        for (q, m) in [(0, rq.be), (1, rq.bk), (2, rq.bk), (3, rq.be), (4, rq.vi), (5, rq.vi), (6, rq.vo), (7, rq.vo)] {
            qsel_ep[q] = map(m);
        }
        qsel_ep[tx::QSEL_BEACON as usize] = map(rq.hi);
        qsel_ep[tx::QSEL_HIGH as usize] = map(rq.hi);
        qsel_ep[tx::QSEL_MGMT as usize] = map(rq.mg);
        qsel_ep[tx::QSEL_H2C as usize] = map(rq.hi);

        let mut tx_eps = Vec::new();
        for a in &out_eps {
            let ep = iface.endpoint::<Bulk, Out>(*a)?;
            tx_eps.push(Mutex::new(TxEp { ep, health: health.clone(), free: Vec::new(), agg: None, agg_n: 0, transfers: 0 }));
        }

        let mac = hal.efuse.mac_addr;
        Ok(Device {
            hal: Arc::new(Mutex::new(hal)),
            health,
            powered: Arc::new(AtomicBool::new(false)),
            iface,
            in_ep,
            tx_eps,
            qsel_ep,
            sh: Arc::new(Shared {
                channel: AtomicU8::new(1),
                bw: AtomicU8::new(0),
                peers: Mutex::new(Vec::new()),
                peer_addrs: Mutex::new(Vec::new()),
                peer_rssi_x16: std::array::from_fn(|_| AtomicU64::new(0)),
                ampdu_tids: AtomicU8::new(0),
                rx_frames: AtomicU64::new(0),
                rx_dropped: AtomicU64::new(0),
                rx_c2h: AtomicU64::new(0),
                rx_crc: AtomicU64::new(0),
                usb_rx_errors: AtomicU64::new(0),
                rx_transfers: AtomicU64::new(0),
                tx_frames: AtomicU64::new(0),
                tx_errors: AtomicU64::new(0),
                ra_reports: AtomicU64::new(0),
                need_rfk: AtomicBool::new(false),
                rfk_at: AtomicU16::new(0),
                scan_relaxed: AtomicBool::new(false),
                last_ra: std::array::from_fn(|_| AtomicU64::new(0)),
                rx_notify: Mutex::new(None),
                last_rx_ms: AtomicU64::new(0),
                epoch: Instant::now(),
            }),
            rx: Mutex::new(None),
            rx_thread: None,
            wd_thread: None,
            stop: Arc::new(AtomicBool::new(false)),
            fw_version: None,
            mac,
            ap: AtomicBool::new(false),
            ports: port::Ports::default(),
        })
    }

    /// Power on, download firmware, init MAC/BB/RF, enable RX on channel 1.
    pub fn init(&mut self, fw: &[u8]) -> Result<()> {
        let ver = fw::parse_version(fw)?;
        registry_add(self);
        {
            let mut hal = self.hal.lock().unwrap();
            self.powered.store(true, Ordering::SeqCst);
            if let Err(e) = hal.power_on(fw) {
                // A chip left half-initialised (e.g. a previous owner was SIGKILLed) can fail
                // power-on; run the full card-disable flow and power on once more.
                if self.health.gone.load(Ordering::Relaxed) || self.health.wedged.load(Ordering::Relaxed) {
                    return Err(e);
                }
                eprintln!("rtw-usb: power on failed ({e}); card disable + enable and retry");
                let _ = hal.power_off();
                std::thread::sleep(Duration::from_millis(50));
                hal.power_on(fw)?;
            }
            // rtw_vif_port_config(PORT_SET_MAC_ADDR) for port 0
            for (i, b) in self.mac.iter().enumerate() {
                hal.write8(0x0610 + i as u32, *b);
            }
            // add_interface(STATION): net type NO_LINK, bcn_ctrl EN_BCN_FUNCTION
            hal.write32_mask(REG_CR, 0x30000, 0);
            hal.write8_mask(REG_BCN_CTRL, 0xff, BIT_EN_BCN_FUNCTION);
            hal.set_channel_hw(1);
        }
        self.fw_version = Some(ver);
        self.sh.channel.store(1, Ordering::Relaxed);
        self.sh.bw.store(0, Ordering::Relaxed);
        self.start_rx()?;
        self.start_watchdog()?;
        Ok(())
    }

    fn start_rx(&mut self) -> Result<()> {
        if self.rx_thread.is_some() {
            return Ok(());
        }
        let mut ep = self.iface.endpoint::<Bulk, In>(self.in_ep)?;
        let (tx, rx) = sync_channel::<RxFrame>(RX_QUEUE_DEPTH);
        let stop = self.stop.clone();
        let sh = self.sh.clone();
        for _ in 0..RX_TRANSFERS {
            let b = ep.allocate(RX_TRANSFER_SIZE);
            ep.submit(b);
        }
        let h = std::thread::Builder::new()
            .name("rtw-usb-rx".into())
            .spawn({
                let health = self.health.clone();
                move || rx_loop(ep, tx, stop, sh, health)
            })
            .map_err(|e| Error::Usb(e.to_string()))?;
        self.rx_thread = Some(h);
        *self.rx.lock().unwrap() = Some(rx);
        Ok(())
    }

    pub fn mac_addr(&self) -> [u8; 6] {
        self.mac
    }

    pub fn fw_version(&self) -> Option<FwVersion> {
        self.fw_version
    }

    fn start_watchdog(&mut self) -> Result<()> {
        if self.wd_thread.is_some() {
            return Ok(());
        }
        let hal = self.hal.clone();
        let sh = self.sh.clone();
        let stop = self.stop.clone();
        let h = std::thread::Builder::new()
            .name("rtw-usb-wd".into())
            .spawn(move || watchdog(hal, sh, stop))
            .map_err(|e| Error::Usb(e.to_string()))?;
        self.wd_thread = Some(h);
        Ok(())
    }

    /// Primary channel currently tuned.
    pub fn channel(&self) -> u8 {
        self.sh.channel.load(Ordering::Relaxed)
    }

    /// Channel bandwidth currently tuned.
    pub fn bandwidth(&self) -> Bandwidth {
        Bandwidth::from_code(self.sh.bw.load(Ordering::Relaxed))
    }

    /// Tune to a 20 MHz channel (1-14, 36-177).
    pub fn set_channel(&self, ch: u8) -> Result<()> {
        let valid = (1..=14).contains(&ch) || (36..=177).contains(&ch);
        if !valid {
            return Err(Error::InvalidArgument(format!("channel {ch}")));
        }
        self.set_channel_bw(ch, Bandwidth::Bw20)
    }

    /// Tune to `primary` with a 20/40/80 MHz channel (rtw88xxa_set_channel).
    /// 5 GHz 40/80 MHz use the standard channel blocks (e.g. 157 @ 80 MHz ->
    /// center 155, 149-161). If a peer is set, its rate adaptation is
    /// refreshed for the new width.
    pub fn set_channel_bw(&self, primary: u8, bw: Bandwidth) -> Result<()> {
        self.set_channel_opts(primary, bw, ChanOpts::default())
    }

    /// [`set_channel_bw`](Self::set_channel_bw) with an explicit center
    /// channel (2.4 GHz HT40 secondary offset) and scan-visit handling, see
    /// [`ChanOpts`].
    pub fn set_channel_opts(&self, primary: u8, bw: Bandwidth, o: ChanOpts) -> Result<()> {
        let valid = (1..=14).contains(&primary) || (36..=177).contains(&primary);
        if !valid {
            return Err(Error::InvalidArgument(format!("channel {primary}")));
        }
        let (center, idx) = channel_params_center(primary, bw, o.center)?;
        let mut hal = self.hal.lock().unwrap();
        let before = hal.error_count();
        hal.set_channel_hw_bw(center, bw, idx);
        if o.scan {
            // rtw_core_scan_start: DIG off at max coverage; mac80211's
            // FIF_BCN_PRBRESP_PROMISC: other BSSs' beacons / probe responses pass
            hal.dig_scan_start();
            if hal.rcr & BIT_CBSSID_BCN != 0 {
                hal.rcr &= !BIT_CBSSID_BCN;
                let rcr = hal.rcr;
                hal.write32(REG_RCR, rcr);
                self.sh.scan_relaxed.store(true, Ordering::Relaxed);
            }
        } else {
            hal.dig_scan_end();
            if self.sh.scan_relaxed.swap(false, Ordering::Relaxed) {
                hal.rcr |= BIT_CBSSID_BCN;
                let rcr = hal.rcr;
                hal.write32(REG_RCR, rcr);
            }
            // rtw_set_channel: calibrate before the next unicast TX (mgd_prepare_tx).
            // Scan visits never calibrate, so returning to the calibrated channel
            // keeps its IQK.
            if self.sh.rfk_at.load(Ordering::Relaxed) != rfk_key(center, bw) {
                self.sh.need_rfk.store(true, Ordering::Relaxed);
            }
        }
        self.sh.channel.store(primary, Ordering::Relaxed);
        self.sh.bw.store(bw as u8, Ordering::Relaxed);
        if hal.error_count() != before {
            return Err(Error::Usb("register access failed during set_channel".into()));
        }
        if o.scan {
            return Ok(());
        }
        let mut peers = self.sh.peers.lock().unwrap();
        for p in peers.iter_mut() {
            p.ra = ra::compute(&p.caps, hal.band, bw, p.rssi_level);
            hal.send_h2c(fw::ra_info(&ra_info_cmd(&p.ra, p.mac_id, 0, false)))?;
        }
        Ok(())
    }

    /// rtw_chip_prepare_tx: run the pending RF calibration (IQK) now. Called
    /// automatically before the first unicast frame after a channel switch.
    pub fn prepare_tx(&self) {
        if self.sh.need_rfk.swap(false, Ordering::Relaxed) {
            let mut hal = self.hal.lock().unwrap();
            hal.phy_calibration();
            self.sh.rfk_at.store(rfk_key(hal.channel, hal.bw), Ordering::Relaxed);
        }
    }

    /// RF state for diagnostics: last IQK, thermal tracking, DIG and the TX
    /// power index per rate at the current channel/bandwidth.
    pub fn rf_status(&self) -> RfStatus {
        let hal = self.hal.lock().unwrap();
        let rates: Vec<u8> = (if hal.band == Band::G2 { 0x00 } else { 0x04 }..=0x13).chain(0x2c..=0x35).collect();
        RfStatus {
            iqk: hal.last_iqk.map(|r| format!("{r:?}")),
            thermal: hal.pwrtrk.thermal_value,
            thermal_avg: hal.pwrtrk.thermal_avg,
            thermal_efuse: hal.efuse.thermal_meter,
            delta_power_index: hal.pwrtrk.delta_power_index,
            igi: hal.read32_mask(REG_RXIGI_A, 0x7f) as u8,
            fa_ofdm: hal.dm.ofdm_fa_cnt,
            fa_cck: hal.dm.cck_fa_cnt,
            cca: hal.dm.total_cca_cnt,
            ofdm_ok: hal.dm.ofdm_ok_cnt + hal.dm.ht_ok_cnt + hal.dm.vht_ok_cnt,
            ofdm_err: hal.dm.ofdm_err_cnt + hal.dm.ht_err_cnt + hal.dm.vht_err_cnt,
            tx_power: rates
                .into_iter()
                .map(|r| {
                    let p = hal.tx_power_params(r);
                    (Rate::from_desc(r), p.base, p.offset, p.limit, hal.tx_pwr_tbl[r as usize])
                })
                .collect(),
            btcoex: hal.btcoex,
            btcoex_board: hal.efuse.btcoex_board,
            rf_board_option: hal.efuse.rf_board_option,
            bt_setting: hal.efuse.bt_setting,
        }
    }

    /// Register the associated AP (mac_id 0) with the firmware: RA info H2C
    /// (rtw_update_sta_info) + media status "connected" (rtw_sta_add). Call after
    /// association, once the channel width is final. Enables `Rate::Auto`.
    pub fn set_peer(&self, p: &PeerCaps) -> Result<()> {
        self.add_client(0, p)
    }

    /// Forget the peer (disconnect): media status "disconnected", A-MPDU off.
    pub fn clear_peer(&self) -> Result<()> {
        self.sh.ampdu_tids.store(0, Ordering::Relaxed);
        self.remove_client(0)
    }

    /// Register a peer under firmware `mac_id` (rtw_sta_add + rtw_update_sta_info):
    /// in AP mode one per associated client (mac_id = AID, `caps.bssid` = the
    /// client's address). Frames whose receiver address is `caps.bssid` get this
    /// mac_id in the TX descriptor, and `Rate::Auto` data uses its rate adaptation.
    /// Re-adding an existing mac_id replaces it.
    pub fn add_client(&self, mac_id: u8, p: &PeerCaps) -> Result<()> {
        if mac_id as usize >= MAX_MAC_ID {
            return Err(Error::InvalidArgument(format!("mac_id {mac_id}")));
        }
        let mut hal = self.hal.lock().unwrap();
        let ra = ra::compute(p, hal.band, self.bandwidth(), 0);
        // rtw_sta_add: init_ra_lv = 1, reset mask
        hal.send_h2c(fw::ra_info(&ra_info_cmd(&ra, mac_id, 1, false)))?;
        hal.send_h2c(fw::media_status_rpt(mac_id, true))?;
        hal.write32_clr(REG_MACID_PKT_SLEEP, 1 << mac_id);
        self.sh.peer_rssi_x16[mac_id as usize].store(0, Ordering::Relaxed);
        self.sh.last_ra[mac_id as usize].store(0, Ordering::Relaxed);
        {
            let mut a = self.sh.peer_addrs.lock().unwrap();
            a.retain(|(addr, id)| *id != mac_id && *addr != p.bssid);
            a.push((p.bssid, mac_id));
        }
        let mut peers = self.sh.peers.lock().unwrap();
        peers.retain(|x| x.mac_id != mac_id && x.caps.bssid != p.bssid);
        peers.push(PeerState { mac_id, caps: p.clone(), ra, rssi_level: 0 });
        Ok(())
    }

    /// Forget the peer registered under `mac_id` (media status "disconnected").
    pub fn remove_client(&self, mac_id: u8) -> Result<()> {
        let had = {
            let mut peers = self.sh.peers.lock().unwrap();
            let n = peers.len();
            peers.retain(|x| x.mac_id != mac_id);
            n != peers.len()
        };
        self.sh.peer_addrs.lock().unwrap().retain(|(_, id)| *id != mac_id);
        if (mac_id as usize) < MAX_MAC_ID {
            self.sh.peer_rssi_x16[mac_id as usize].store(0, Ordering::Relaxed);
            self.sh.last_ra[mac_id as usize].store(0, Ordering::Relaxed);
        }
        if had {
            let mut hal = self.hal.lock().unwrap();
            hal.write32_clr(REG_MACID_PKT_SLEEP, 1 << mac_id);
            hal.send_h2c(fw::media_status_rpt(mac_id, false))?;
        }
        Ok(())
    }

    /// Pause (`true`) or resume TX to a client in power save (REG_MACID_PKT_SLEEP, one bit
    /// per mac_id): while set, the MAC skips that mac_id's frames already in the TX FIFO
    /// instead of retrying them into a dozing client, which would block the whole data
    /// queue (and USB TX) until the retries run out. Cleared again by add/remove_client.
    pub fn set_client_sleep(&self, mac_id: u8, sleep: bool) {
        if mac_id as usize >= MAX_MAC_ID {
            return;
        }
        let hal = self.hal.lock().unwrap();
        if sleep {
            hal.write32_set(REG_MACID_PKT_SLEEP, 1 << mac_id);
        } else {
            hal.write32_clr(REG_MACID_PKT_SLEEP, 1 << mac_id);
        }
    }

    /// Rate adaptation / RSSI state of one registered peer.
    pub fn peer_stats(&self, mac_id: u8) -> PeerStats {
        let i = (mac_id as usize).min(MAX_MAC_ID - 1);
        let ra = self.sh.last_ra[i].load(Ordering::Relaxed);
        PeerStats {
            tx_rate: if ra & 0x8000 != 0 { Some(Rate::from_desc((ra & 0x7f) as u8)) } else { None },
            tx_sgi: ra & 0x80 != 0,
            tx_bw: Bandwidth::from_code(((ra >> 8) & 0x3) as u8),
            rssi: (self.sh.peer_rssi_x16[i].load(Ordering::Relaxed) / 16) as u8,
        }
    }

    /// Switch port 0 to AP mode (rtw_ops_add_interface for NL80211_IFTYPE_AP +
    /// rtw_vif_port_config): MSR net type AP, BSSID = our MAC, BCN_CTRL
    /// EN_BCN_FUNCTION | DIS_TSF_UDT, beacon interval, and an RX filter that
    /// does not check the BSSID (clients' ToDS frames carry our MAC as A1 and
    /// are matched by address, probe requests are broadcast). The chip ACKs
    /// unicast frames to our MAC in hardware. Beacons are sent either by the
    /// caller (software beacons via `send`) or by the hardware after `set_beacon`.
    pub fn start_ap(&self, beacon_interval_tu: u16) -> Result<()> {
        let ap_mac = self.ap_mac_addr();
        let mut hal = self.hal.lock().unwrap();
        let before = hal.error_count();
        for (i, v) in ap_mac.iter().enumerate() {
            hal.write8(REG_BSSID + i as u32, *v);
        }
        hal.write32_mask(REG_CR, 0x30000, RTW_NET_AP_MODE);
        hal.write8(REG_BCN_CTRL, (BIT_EN_BCN_FUNCTION | BIT_DIS_TSF_UDT) as u8);
        hal.write16(REG_MBSSID_BCN_SPACE, beacon_interval_tu.max(10));
        hal.rcr &= !(BIT_CBSSID_BCN | BIT_CBSSID_DATA | BIT_AAP);
        let rcr = hal.rcr;
        hal.write32(REG_RCR, rcr);
        if hal.error_count() != before {
            return Err(Error::Usb("register access failed during start_ap".into()));
        }
        self.ap.store(true, Ordering::Relaxed);
        // rtw_ops_start_ap: chip->ops->phy_calibration
        self.sh.need_rfk.store(false, Ordering::Relaxed);
        hal.phy_calibration();
        self.sh.rfk_at.store(rfk_key(hal.channel, hal.bw), Ordering::Relaxed);
        Ok(())
    }

    /// Leave AP mode: stop hardware beacons, forget all clients, back to "no link".
    pub fn stop_ap(&self) -> Result<()> {
        let ids: Vec<u8> = self.sh.peers.lock().unwrap().iter().map(|p| p.mac_id).collect();
        for id in ids {
            let _ = self.remove_client(id);
        }
        let hal = self.hal.lock().unwrap();
        hal.write32_clr(REG_FWHW_TXQ_CTRL, BIT_EN_BCNQ_DL);
        hal.write32_mask(REG_CR, 0x30000, 0);
        hal.write8(REG_BCN_CTRL, BIT_EN_BCN_FUNCTION as u8);
        for i in 0..6 {
            hal.write8(REG_BSSID + i, 0);
        }
        self.ap.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Hardware beacon (rtw_fw_download_rsvd_page with only the beacon page +
    /// BSS_CHANGED_BEACON_ENABLED): write `beacon` (full 802.11 frame, no FCS)
    /// to the reserved page at the beacon queue boundary and let the MAC send
    /// it every TBTT with the hardware TSF in the timestamp field and hardware
    /// sequence numbers. Call again to update the template; `None` stops beacons.
    pub fn set_beacon(&self, beacon: Option<&[u8]>) -> Result<()> {
        let Some(b) = beacon else {
            self.hal.lock().unwrap().write32_clr(REG_FWHW_TXQ_CTRL, BIT_EN_BCNQ_DL);
            return Ok(());
        };
        if b.len() < 24 || b.len() + tx::TX_DESC_SIZE > (hal::RSVD_DRV_PG_NUM * 256) as usize {
            return Err(Error::InvalidArgument(format!("beacon length {}", b.len())));
        }
        let band = if self.channel() > 14 { Band::G5 } else { Band::G2 };
        let mut p = tx::TxDescParams::for_frame(b, Rate::lowest_for_channel(self.channel()), band);
        p.qsel = tx::QSEL_BEACON;
        p.en_hwseq = true;
        p.bmc = true;
        let ep_idx = self.qsel_ep[tx::QSEL_BEACON as usize]
            .ok_or_else(|| Error::InvalidArgument("no endpoint for the beacon queue".into()))?;

        let hal = self.hal.lock().unwrap();
        let bcn_ctrl = hal.read8(REG_BCN_CTRL);
        // rtw_fw_write_data_rsvd_page (8051 WCPU)
        hal.write32_set(REG_DWBCN0_CTRL, BIT_BCN_VALID);
        let cr1 = hal.read8(REG_CR + 1);
        hal.write8(REG_CR + 1, cr1 | (BIT_ENSWBCN >> 8) as u8);
        hal.write8(REG_BCN_CTRL, (bcn_ctrl & !(BIT_EN_BCN_FUNCTION as u8)) | BIT_DIS_TSF_UDT as u8);
        let r = (|| -> Result<()> {
            let mut tep = self.tx_eps[ep_idx].lock().unwrap();
            tep.submit();
            tep.reap(1)?;
            let mut buf = Buffer::new((tx::TX_DESC_SIZE + b.len()).max(512));
            let d = buf.extend_fill(tx::TX_DESC_SIZE, 0);
            p.write(d);
            buf.extend_from_slice(b);
            let mps = tep.ep.max_packet_size();
            let zlp = buf.len() % mps == 0;
            tep.ep.submit(buf);
            if zlp {
                tep.ep.submit(Buffer::new(0));
            }
            tep.reap(1)?;
            drop(tep);
            if !hal.check_hw_ready(REG_DWBCN0_CTRL, BIT_BCN_VALID, 1) {
                return Err(Error::Hw("beacon download: BCN_VALID not set".into()));
            }
            Ok(())
        })();
        // restore
        hal.write16(REG_FIFOPAGE_CTRL_2, (hal.rsvd_boundary() as u32 | BIT_BCN_VALID_V1) as u16);
        hal.write8(REG_BCN_CTRL, bcn_ctrl);
        hal.write8(REG_CR + 1, cr1);
        r?;
        hal.write32_set(REG_FWHW_TXQ_CTRL, BIT_EN_BCNQ_DL);
        Ok(())
    }

    /// Current hardware TSF (microseconds).
    pub fn tsf(&self) -> u64 {
        let hal = self.hal.lock().unwrap();
        let lo = hal.read32(REG_TSFTR) as u64;
        let hi = hal.read32(REG_TSFTR + 4) as u64;
        hi << 32 | lo
    }

    /// Alternative to `TxOpts::ampdu`: mark a TID as having an established TX
    /// block-ack session, so all QoS data frames of that TID sent with
    /// `Rate::Auto` get the A-MPDU descriptor bits. Cleared by `clear_peer`.
    pub fn set_ampdu(&self, tid: u8, enabled: bool) {
        let bit = 1u8 << (tid & 7);
        if enabled {
            self.sh.ampdu_tids.fetch_or(bit, Ordering::Relaxed);
        } else {
            self.sh.ampdu_tids.fetch_and(!bit, Ordering::Relaxed);
        }
    }

    /// Debug counters (cheap, lock-free).
    pub fn stats(&self) -> Stats {
        let sh = &self.sh;
        let ra = sh.last_ra[0].load(Ordering::Relaxed);
        Stats {
            rx_frames: sh.rx_frames.load(Ordering::Relaxed),
            rx_dropped: sh.rx_dropped.load(Ordering::Relaxed),
            rx_c2h: sh.rx_c2h.load(Ordering::Relaxed),
            rx_crc_errors: sh.rx_crc.load(Ordering::Relaxed),
            usb_rx_errors: sh.usb_rx_errors.load(Ordering::Relaxed),
            rx_transfers: sh.rx_transfers.load(Ordering::Relaxed),
            tx_frames: sh.tx_frames.load(Ordering::Relaxed),
            tx_errors: sh.tx_errors.load(Ordering::Relaxed),
            tx_transfers: self.tx_eps.iter().map(|e| e.lock().unwrap().transfers).sum(),
            ra_reports: sh.ra_reports.load(Ordering::Relaxed),
            last_tx_rate: if ra & 0x8000 != 0 { Some(Rate::from_desc((ra & 0x7f) as u8)) } else { None },
            last_tx_sgi: ra & 0x80 != 0,
            last_tx_bw: Bandwidth::from_code(((ra >> 8) & 0x3) as u8),
            peer_rssi: (sh.peer_rssi_x16[0].load(Ordering::Relaxed) / 16) as u8,
        }
    }

    /// Register a callback the RX thread calls (from its own thread) after it
    /// queued one or more frames, e.g. to wake an event loop. Keep it cheap.
    pub fn set_rx_notify(&self, f: Option<Box<dyn Fn() + Send + Sync>>) {
        *self.sh.rx_notify.lock().unwrap() = f.map(Arc::from);
    }

    /// Enable/disable promiscuous RX (accept frames to any address; debug/sniffing).
    pub fn set_promiscuous(&self, on: bool) {
        let mut hal = self.hal.lock().unwrap();
        if on {
            hal.rcr |= BIT_AAP;
        } else {
            hal.rcr &= !BIT_AAP;
        }
        let rcr = hal.rcr;
        hal.write32(REG_RCR, rcr);
    }

    /// Set (Some) or clear (None) the BSSID filter and "associated" state
    /// (MSR net type, BSSID register, RCR CBSSID_DATA/CBSSID_BCN).
    pub fn set_bssid(&self, bssid: Option<[u8; 6]>) -> Result<()> {
        if self.ports.sta_port() == 1 {
            return self.set_bssid_port1(bssid);
        }
        let mut hal = self.hal.lock().unwrap();
        let b = bssid.unwrap_or([0; 6]);
        for (i, v) in b.iter().enumerate() {
            hal.write8(0x0618 + i as u32, *v);
        }
        if bssid.is_some() {
            hal.write32_mask(REG_CR, 0x30000, 2); // RTW_NET_MGD_LINKED
            hal.rcr |= BIT_CBSSID_BCN | BIT_CBSSID_DATA;
        } else {
            hal.write32_mask(REG_CR, 0x30000, 0); // RTW_NET_NO_LINK
            hal.rcr &= !(BIT_CBSSID_BCN | BIT_CBSSID_DATA);
        }
        let rcr = hal.rcr;
        hal.write32(REG_RCR, rcr);
        self.sh.scan_relaxed.store(false, Ordering::Relaxed);
        Ok(())
    }

    /// Enable/disable USB RX aggregation (rtw_usb_dynamic_rx_agg_v2).
    pub fn set_rx_aggregation(&self, enable: bool) {
        self.hal.lock().unwrap().set_rx_agg(enable);
    }

    /// Tune USB RX aggregation (debug): REG_RXDMA_AGG_PG_TH size threshold
    /// and DMA_AGG_TO timeout, as rtw_usb_dynamic_rx_agg_v2 programs them.
    pub fn set_rx_aggregation_params(&self, size: u8, timeout: u8) {
        let hal = self.hal.lock().unwrap();
        hal.write16(REG_RXDMA_AGG_PG_TH, size as u16 | (timeout as u16) << 8);
        hal.write8_set(REG_TXDMA_PQ_MAP, BIT_RXDMA_AGG_EN);
    }

    /// Transmit a complete 802.11 frame (no FCS). Sequence number is taken
    /// from the frame header (software sequence numbering). Also submits
    /// everything queued by `send_queued`.
    pub fn send(&self, frame: &[u8], opts: TxOpts) -> Result<()> {
        let r = self.send_queued(frame, opts);
        self.flush_tx();
        r
    }

    /// Like `send`, but the frame may wait in a partially filled USB transfer
    /// so several frames share one bulk-OUT transfer (USB TX aggregation, as
    /// rtw_usb_tx_write + rtw_usb_tx_kick_off). Full transfers are submitted
    /// right away; call `flush_tx` once no more frames are immediately pending.
    pub fn send_queued(&self, frame: &[u8], opts: TxOpts) -> Result<()> {
        if frame.len() < 10 || frame.len() > 4000 {
            return Err(Error::InvalidArgument(format!("frame length {}", frame.len())));
        }
        if self.health.gone.load(Ordering::Relaxed) {
            return Err(Error::Disconnected);
        }
        if frame[4] & 1 == 0 && self.sh.need_rfk.load(Ordering::Relaxed) {
            self.prepare_tx();
        }
        let band = if self.channel() > 14 { Band::G5 } else { Band::G2 };
        let p = self.desc_params(frame, opts.rate, opts.ampdu, band);
        let ep_idx = self.qsel_ep[p.qsel as usize]
            .ok_or_else(|| Error::InvalidArgument(format!("no endpoint for qsel {}", p.qsel)))?;
        let mut tep = self.tx_eps[ep_idx].lock().unwrap();
        if let Err(e) = tep.push(&p, frame) {
            self.sh.tx_errors.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
        self.sh.tx_frames.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    /// Submit all partially filled TX transfers (rtw_usb_tx_kick_off).
    pub fn flush_tx(&self) {
        for ep in &self.tx_eps {
            let mut tep = ep.lock().unwrap();
            if tep.agg.is_some() {
                tep.submit();
            }
        }
    }

    fn desc_params(&self, frame: &[u8], rate: Rate, ampdu: bool, band: Band) -> tx::TxDescParams {
        let fc = u16::from_le_bytes([frame[0], frame[1]]);
        let is_data = (fc >> 2) & 3 == 2;
        let unicast = frame[4] & 1 == 0;
        let fallback = if band == Band::G5 { Rate::Ofdm6 } else { Rate::Cck1 };
        let peers = self.sh.peers.lock().unwrap();
        let ps = if unicast { peers.iter().find(|p| frame[4..10] == p.caps.bssid) } else { None };
        if rate != Rate::Auto || !is_data || ps.is_none() {
            let mut p = tx::TxDescParams::for_frame(frame, if rate == Rate::Auto { fallback } else { rate }, band);
            if let Some(ps) = ps {
                p.mac_id = ps.mac_id;
            }
            return p;
        }
        let ps = ps.unwrap();
        let mut p = tx::TxDescParams::for_frame(frame, fallback, band);
        p.mac_id = ps.mac_id;
        p.use_rate = false;
        p.rate = ps.ra.highest;
        p.rate_id = ps.ra.rate_id as u32;
        p.bw = ps.ra.bw_mode;
        p.ldpc = ps.ra.ldpc;
        let qos = (fc >> 4) & 0x8 != 0;
        let tids = if ps.mac_id == 0 { self.sh.ampdu_tids.load(Ordering::Relaxed) } else { 0 };
        if qos && p.qsel < 8 && (ampdu || tids & (1 << p.qsel) != 0) {
            p.ampdu_en = true;
            // get_tx_ampdu_factor
            p.ampdu_factor = ((4u32 << ps.caps.ampdu_factor.min(3)) - 1) as u8;
            p.ampdu_density = ps.caps.ampdu_density & 7;
        }
        p
    }

    /// Wait up to `timeout` for a received frame. `Duration::ZERO` never blocks.
    pub fn recv(&self, timeout: Duration) -> Result<Option<RxFrame>> {
        let g = self.rx.lock().unwrap();
        let rx = g.as_ref().ok_or_else(|| Error::InvalidArgument("init() not called".into()))?;
        if timeout.is_zero() {
            return match rx.try_recv() {
                Ok(f) => Ok(Some(f)),
                Err(TryRecvError::Empty) => Ok(None),
                Err(TryRecvError::Disconnected) => Err(Error::Disconnected),
            };
        }
        match rx.recv_timeout(timeout) {
            Ok(f) => Ok(Some(f)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(RecvTimeoutError::Disconnected) => Err(Error::Disconnected),
        }
    }

    /// Wait up to `timeout` for the first frame, then drain everything already
    /// queued (up to `max`) into `out` under one lock. Returns the number added.
    pub fn recv_batch(&self, timeout: Duration, out: &mut Vec<RxFrame>, max: usize) -> Result<usize> {
        let g = self.rx.lock().unwrap();
        let rx = g.as_ref().ok_or_else(|| Error::InvalidArgument("init() not called".into()))?;
        let first = if timeout.is_zero() {
            match rx.try_recv() {
                Ok(f) => f,
                Err(TryRecvError::Empty) => return Ok(0),
                Err(TryRecvError::Disconnected) => return Err(Error::Disconnected),
            }
        } else {
            match rx.recv_timeout(timeout) {
                Ok(f) => f,
                Err(RecvTimeoutError::Timeout) => return Ok(0),
                Err(RecvTimeoutError::Disconnected) => return Err(Error::Disconnected),
            }
        };
        out.push(first);
        let mut n = 1;
        while n < max {
            match rx.try_recv() {
                Ok(f) => {
                    out.push(f);
                    n += 1;
                }
                Err(_) => break,
            }
        }
        Ok(n)
    }

    /// Raw register access for debugging.
    pub fn read32(&self, addr: u32) -> u32 {
        self.hal.lock().unwrap().read32(addr)
    }
    pub fn write32(&self, addr: u32, v: u32) {
        self.hal.lock().unwrap().write32(addr, v)
    }
}

impl Drop for Device {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.rx_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.wd_thread.take() {
            let _ = h.join();
        }
        self.power_off();
    }
}

impl Device {
    /// Power the chip off now (card disable; idempotent, also run by Drop) and stop the
    /// RX / watchdog threads. Skipped when the device is gone or wedged (nothing would
    /// answer). The Device is unusable afterwards; `recv` reports Disconnected.
    pub fn power_off(&self) {
        self.stop.store(true, Ordering::Relaxed);
        power_off_hal(&self.hal, &self.powered, &self.health);
    }

    /// Link state of the adapter as far as the driver can tell; see [`Health`].
    pub fn health(&self) -> Health {
        health_of(&self.health, &self.sh, &self.powered)
    }

    /// Time since the last completed bulk-IN transfer (None before the first one).
    pub fn rx_idle(&self) -> Option<Duration> {
        rx_idle(&self.sh)
    }

}

/// What [`Device::health`] reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Health {
    Ok,
    /// Unplugged (or re-enumerated): transfers report "disconnected".
    Gone,
    /// Control transfers keep failing (chip's USB side stuck).
    Wedged,
    /// Control transfers work but the firmware / RX path does not.
    FirmwareHang(String),
}

/// No completed bulk-IN transfer for this long counts as a firmware / RX hang (beacons
/// from our own or neighbouring BSSs, C2H reports and RX aggregation keep it far shorter).
pub const RX_HANG: Duration = Duration::from_secs(15);

fn rx_idle(sh: &Shared) -> Option<Duration> {
    let ms = sh.last_rx_ms.load(Ordering::Relaxed);
    (ms != 0).then(|| sh.epoch.elapsed().saturating_sub(Duration::from_millis(ms)))
}

fn health_of(h: &usb::UsbHealth, sh: &Shared, powered: &AtomicBool) -> Health {
    if h.gone.load(Ordering::Relaxed) {
        return Health::Gone;
    }
    if h.wedged.load(Ordering::Relaxed) {
        return Health::Wedged;
    }
    let h2c = h.h2c_consecutive.load(Ordering::Relaxed);
    if h2c >= 3 {
        return Health::FirmwareHang(format!("{h2c} H2C commands in a row not taken by the firmware"));
    }
    if let Some(idle) = rx_idle(sh) {
        if idle > RX_HANG && powered.load(Ordering::Relaxed) {
            return Health::FirmwareHang(format!("no USB RX for {} s", idle.as_secs()));
        }
    }
    Health::Ok
}

fn power_off_hal(hal: &Mutex<Hal>, powered: &AtomicBool, health: &usb::UsbHealth) {
    if !powered.swap(false, Ordering::SeqCst) {
        return;
    }
    if health.gone.load(Ordering::Relaxed) || health.wedged.load(Ordering::Relaxed) {
        return;
    }
    // try_lock with a deadline: the caller may be a panic hook on a thread that holds it
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match hal.try_lock() {
            Ok(h) => {
                led::set(&h, false);
                match h.power_off() {
                    Ok(()) => eprintln!("rtw-usb: adapter powered off"),
                    Err(e) => eprintln!("rtw-usb: power off failed: {e}"),
                }
                return;
            }
            Err(std::sync::TryLockError::Poisoned(p)) => {
                let _ = p.into_inner().power_off();
                return;
            }
            Err(std::sync::TryLockError::WouldBlock) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(10)),
            Err(std::sync::TryLockError::WouldBlock) => {
                eprintln!("rtw-usb: power off skipped (device busy)");
                return;
            }
        }
    }
}

struct Live {
    hal: std::sync::Weak<Mutex<Hal>>,
    powered: Arc<AtomicBool>,
    health: Arc<usb::UsbHealth>,
    stop: Arc<AtomicBool>,
    sh: Arc<Shared>,
}

static LIVE: Mutex<Vec<Live>> = Mutex::new(Vec::new());

fn registry_add(d: &Device) {
    let mut l = LIVE.lock().unwrap_or_else(|p| p.into_inner());
    l.retain(|x| x.hal.strong_count() > 0);
    if !l.iter().any(|x| Arc::ptr_eq(&x.powered, &d.powered)) {
        l.push(Live { hal: Arc::downgrade(&d.hal), powered: d.powered.clone(), health: d.health.clone(), stop: d.stop.clone(), sh: d.sh.clone() });
    }
}

/// Power off every adapter this process has initialised and stop their threads, wherever
/// the `Device` handles are (other threads may still hold `Arc<Device>`s). For panic hooks,
/// atexit and supervisors after a run loop returned with an error. Idempotent.
pub fn shutdown_all() {
    let l = std::mem::take(&mut *LIVE.lock().unwrap_or_else(|p| p.into_inner()));
    for x in l {
        x.stop.store(true, Ordering::Relaxed);
        if let Some(h) = x.hal.upgrade() {
            power_off_hal(&h, &x.powered, &x.health);
        }
        // Handles still held elsewhere fail fast from now on (no USB timeouts against a
        // powered-off chip); the run loop sees "disconnected" and lets go of the device.
        x.health.gone.store(true, Ordering::Relaxed);
    }
}

/// Health of the adapter(s) currently in use (worst first); Health::Ok when none.
pub fn health_all() -> Health {
    let l = LIVE.lock().unwrap_or_else(|p| p.into_inner());
    let mut worst = Health::Ok;
    for x in l.iter().filter(|x| x.hal.strong_count() > 0 && x.powered.load(Ordering::Relaxed)) {
        match health_of(&x.health, &x.sh, &x.powered) {
            Health::Gone => return Health::Gone,
            Health::Ok => {}
            h if worst == Health::Ok || h == Health::Wedged => worst = h,
            _ => {}
        }
    }
    worst
}

/// Debug: make the adapter drop off the bus and enumerate again while in use (simulated
/// unplug + replug). nusb refuses a reset on a handle with claimed interfaces and a second
/// handle cannot open the device, so this resets the adapter's port on its parent hub.
pub fn debug_reenumerate_all() -> Result<()> {
    let info = nusb::list_devices()
        .wait()?
        .find(|d| USB_IDS.contains(&(d.vendor_id(), d.product_id())))
        .ok_or(Error::NotFound)?;
    let hp = hub_port(&info).ok_or_else(|| Error::InvalidArgument("adapter is not behind a hub we can open".into()))?;
    hp.reset_port()
}

fn ra_info_cmd(ra: &ra::RaParams, mac_id: u8, init_ra_lv: u8, no_update: bool) -> fw::RaInfo {
    fw::RaInfo {
        mac_id,
        rate_id: ra.rate_id,
        init_ra_lv,
        sgi: ra.sgi,
        bw_mode: ra.bw_mode,
        ldpc: ra.ldpc,
        no_update,
        vht_en: ra.vht as u8,
        ra_mask: ra.ra_mask as u32,
    }
}

/// rtw_watch_dog_work subset: every 2 s send the peer RSSI to the firmware
/// (rtw_phy_stat_rssi -> rtw_fw_send_rssi_info) and every 8 s refresh the RA
/// mask for the RSSI level (rtw_phy_ra_info_update).
fn watchdog(hal: Arc<Mutex<Hal>>, sh: Arc<Shared>, stop: Arc<AtomicBool>) {
    let mut tick: u32 = 0;
    let mut next = Instant::now() + Duration::from_secs(2);
    let mut led = led::Activity::default();
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(Duration::from_millis(100));
        {
            let frames = sh.rx_frames.load(Ordering::Relaxed) + sh.tx_frames.load(Ordering::Relaxed);
            let Ok(h) = hal.lock() else { return };
            led.tick(&h, frames);
        }
        if Instant::now() < next {
            continue;
        }
        next += Duration::from_secs(2);
        tick = tick.wrapping_add(1);
        // lock order: hal before peers (as in set_channel_bw / add_client)
        let Ok(mut hal) = hal.lock() else { return };
        let mut peers = sh.peers.lock().unwrap();
        for p in peers.iter_mut() {
            let rssi = (sh.peer_rssi_x16[p.mac_id as usize].load(Ordering::Relaxed) / 16) as u8;
            if rssi > 0 {
                let _ = hal.send_h2c(fw::rssi_info(p.mac_id, rssi, false));
                p.rssi_level = ra::rssi_level(p.rssi_level, rssi);
            }
            if tick % 4 == 0 {
                let bw = Bandwidth::from_code(sh.bw.load(Ordering::Relaxed));
                p.ra = ra::compute(&p.caps, hal.band, bw, p.rssi_level);
                let _ = hal.send_h2c(fw::ra_info(&ra_info_cmd(&p.ra, p.mac_id, 0, true)));
            }
        }
        // rtw_phy_dynamic_mechanism: DIG, CCK PD, power tracking
        let min_rssi = peers.iter().map(|p| (sh.peer_rssi_x16[p.mac_id as usize].load(Ordering::Relaxed) / 16) as u8).min();
        let tx_rate = peers
            .first()
            .map(|p| sh.last_ra[p.mac_id as usize].load(Ordering::Relaxed))
            .filter(|v| v & 0x8000 != 0)
            .map(|v| (v & 0x7f) as u8)
            .unwrap_or(0);
        drop(peers);
        hal.dynamic_mechanism(min_rssi, tx_rate);
    }
}

fn handle_c2h(sh: &Shared, c2h: &[u8]) {
    sh.rx_c2h.fetch_add(1, Ordering::Relaxed);
    if c2h.len() < 2 {
        return;
    }
    let payload = &c2h[2..];
    if c2h[0] == fw::C2H_RA_RPT && payload.len() >= 2 && (payload[1] as usize) < MAX_MAC_ID {
        let rate = payload[0] & 0x7f;
        let sgi = payload[0] >> 7;
        let bw = if payload.len() >= 7 { payload[6] & 3 } else { sh.bw.load(Ordering::Relaxed) };
        sh.last_ra[payload[1] as usize].store(rate as u64 | (sgi as u64) << 7 | (bw as u64) << 8 | 0x8000, Ordering::Relaxed);
        sh.ra_reports.fetch_add(1, Ordering::Relaxed);
    }
}

fn rx_loop(mut ep: nusb::Endpoint<Bulk, In>, tx: SyncSender<RxFrame>, stop: Arc<AtomicBool>, sh: Arc<Shared>, health: Arc<usb::UsbHealth>) {
    let mut errors = 0u32;
    let sim_hang = std::env::var("RTWMAC_SIMULATE_RX_HANG").ok().and_then(|v| v.parse::<u64>().ok()).map(Duration::from_secs);
    while !stop.load(Ordering::Relaxed) {
        let Some(c) = ep.wait_next_complete(Duration::from_millis(100)) else {
            continue;
        };
        let ch = sh.channel.load(Ordering::Relaxed);
        let mut queued = 0u32;
        // RTWMAC_SIMULATE_RX_HANG=SECS: after SECS the RX path goes silent (firmware hang test)
        if sim_hang.is_some_and(|t| sh.epoch.elapsed() > t) {
            let mut b = c.buffer;
            b.clear();
            b.set_requested_len(RX_TRANSFER_SIZE);
            ep.submit(b);
            continue;
        }
        match c.status {
            Ok(()) => {
                errors = 0;
                sh.rx_transfers.fetch_add(1, Ordering::Relaxed);
                sh.last_rx_ms.store((sh.epoch.elapsed().as_millis() as u64).max(1), Ordering::Relaxed);
                let peers = sh.peer_addrs.lock().unwrap();
                let data = &c.buffer[..c.actual_len.min(c.buffer.len())];
                rx::for_each_pkt(data, |p| {
                    if p.is_c2h {
                        // C2H packet: payload is the c2h command, its length includes 2 trailing bytes
                        handle_c2h(&sh, p.frame_with_fcs);
                        return;
                    }
                    let f = p.frame_with_fcs;
                    if p.crc_err {
                        sh.rx_crc.fetch_add(1, Ordering::Relaxed);
                    }
                    if p.has_phy_status && !p.crc_err && f.len() >= 16 {
                        if let Some((_, id)) = peers.iter().find(|(a, _)| f[10..16] == *a) {
                            // ewma_rssi (weight 1/16 here), rssi = dBm + 100
                            let slot = &sh.peer_rssi_x16[*id as usize];
                            let r = (p.rssi_dbm as i32 + 100).clamp(0, 100) as u64 * 16;
                            let old = slot.load(Ordering::Relaxed);
                            let new = if old == 0 { r } else { (old * 15 + r) / 16 };
                            slot.store(new.max(1), Ordering::Relaxed);
                        }
                    }
                    let frame = RxFrame {
                        data: f[..f.len() - 4].to_vec(),
                        rssi_dbm: p.rssi_dbm,
                        channel: ch,
                        rate: Rate::from_desc(p.rate),
                        fcs_ok: !p.crc_err,
                        bw: Bandwidth::from_code(p.bw),
                    };
                    match tx.try_send(frame) {
                        Ok(()) => {
                            queued += 1;
                        }
                        Err(TrySendError::Full(_)) => {
                            sh.rx_dropped.fetch_add(1, Ordering::Relaxed);
                        }
                        Err(TrySendError::Disconnected(_)) => {}
                    }
                });
                drop(peers);
            }
            Err(e) => {
                errors += 1;
                sh.usb_rx_errors.fetch_add(1, Ordering::Relaxed);
                if errors <= 3 {
                    eprintln!("rtw-usb: rx transfer error: {e:?}");
                }
                if matches!(e, nusb::transfer::TransferError::Disconnected) {
                    health.gone.store(true, Ordering::Relaxed);
                    eprintln!("rtw-usb: device disconnected (rx)");
                    return;
                }
                if errors > 100 {
                    return;
                }
                if matches!(e, nusb::transfer::TransferError::Stall) {
                    let _ = ep.clear_halt().wait();
                }
            }
        }
        let mut b = c.buffer;
        b.clear();
        b.set_requested_len(RX_TRANSFER_SIZE);
        ep.submit(b);
        if queued > 0 {
            sh.rx_frames.fetch_add(queued as u64, Ordering::Relaxed);
            let cb = sh.rx_notify.lock().unwrap().clone();
            if let Some(cb) = cb {
                cb();
            }
        }
    }
    ep.cancel_all();
    while ep.pending() > 0 {
        if ep.wait_next_complete(Duration::from_secs(1)).is_none() {
            break;
        }
    }
}

const _: () = {
    const fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<Device>();
};
