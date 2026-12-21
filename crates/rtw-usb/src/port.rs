// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
//
//! Concurrent station + AP on the two MAC ports (repeater mode).
//!
//! Port of rtw88's multi-vif support for the 8821A: the `rtw_vif_port` register table
//! (mac80211.c), `rtw_vif_port_config` (main.c) and `rtw_core_port_switch`. rtw88 runs one
//! STA and one AP vif at once and always moves the AP to port 0 (`rtw_core_port_switch`
//! swaps MAC address, BSSID, net type and BCN_CTRL of the two vifs when an AP comes up on
//! another port): the beacon queue, TBTT and the reserved beacon page belong to port 0.
//! We do the same from the start:
//!
//! | port | role    | MAC address                               | BSSID       | net type (REG_CR) | BCN_CTRL |
//! |------|---------|-------------------------------------------|-------------|-------------------|----------|
//! | 0    | AP      | dongle MAC with the locally-administered bit | = own MAC | bits 17:16 = AP   | 0x550 EN_BCN_FUNCTION \| DIS_TSF_UDT |
//! | 1    | station | dongle MAC (efuse)                        | home AP     | bits 19:18 = MGD_LINKED | 0x551 EN_BCN_FUNCTION |
//!
//! The station keeps the dongle's own MAC (so the macOS network service, DHCP leases and
//! the home router see the same address as in station mode); the AP gets a second address.
//! The MAC hardware-ACKs unicast frames addressed to either port. The RX BSSID filters
//! (RCR CBSSID_DATA / CBSSID_BCN) stay off: frames are steered to the station or the AP
//! in software by address. TX descriptors carry no port on this chip; firmware rate
//! adaptation is per mac_id (station's AP = 0, AP clients = AID 1..N).

use std::sync::Mutex;
use std::sync::atomic::{AtomicU8, Ordering};

use crate::regs::*;
use crate::{Device, Error, Result};

/// rtw_vif_port[] entries for ports 0 and 1 (rtw88 mac80211.c).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PortRegs {
    pub mac_addr: u32,
    pub bssid: u32,
    /// REG_CR mask of the port's network type (MSR).
    pub net_type_mask: u32,
    pub aid: u32,
    pub bcn_ctrl: u32,
}

pub(crate) const PORTS: [PortRegs; 2] = [
    PortRegs { mac_addr: 0x0610, bssid: 0x0618, net_type_mask: 0x30000, aid: 0x06a8, bcn_ctrl: 0x0550 },
    PortRegs { mac_addr: 0x0700, bssid: 0x0708, net_type_mask: 0xc0000, aid: 0x0710, bcn_ctrl: 0x0551 },
];

/// enum rtw_net_type
const NET_NO_LINK: u32 = 0;
const NET_MGD_LINKED: u32 = 2;

/// Port 1 TSF (REG_TSFTR1).
const REG_TSFTR1: u32 = 0x0568;

/// Which port the station uses and the AP's address (concurrent mode).
#[derive(Default)]
pub(crate) struct Ports {
    /// 0: single-role (station or AP on port 0), 1: station on port 1, AP on port 0.
    sta_port: AtomicU8,
    ap_mac: Mutex<Option<[u8; 6]>>,
}

impl Ports {
    pub(crate) fn sta_port(&self) -> usize {
        self.sta_port.load(Ordering::Relaxed) as usize
    }
    pub(crate) fn ap_mac(&self) -> Option<[u8; 6]> {
        *self.ap_mac.lock().unwrap()
    }
}

/// The AP's address in concurrent mode: the dongle MAC with bit 1 of the first byte
/// (locally administered) flipped, so the two never collide.
pub fn ap_address(mac: [u8; 6]) -> [u8; 6] {
    let mut m = mac;
    m[0] ^= 0x02;
    m
}

fn write_addr(hal: &crate::hal::Hal, start: u32, a: &[u8; 6]) {
    for (i, b) in a.iter().enumerate() {
        hal.write8(start + i as u32, *b);
    }
}

impl Device {
    /// Enter concurrent station + AP mode (rtw_ops_add_interface for a STATION vif on port 1
    /// + an AP vif on port 0, as after rtw_core_port_switch). Call once, right after `init`
    /// and before the station connects or `start_ap`. Afterwards `set_bssid` drives port 1,
    /// `start_ap` uses port 0 with the returned AP address as MAC and BSSID, and the RX
    /// BSSID filter stays off. Returns the AP address.
    pub fn enable_concurrent(&self) -> Result<[u8; 6]> {
        let ap_mac = ap_address(self.mac);
        let mut hal = self.hal.lock().unwrap();
        let before = hal.error_count();
        let (p0, p1) = (PORTS[0], PORTS[1]);
        // port 1: station vif with the dongle's own address, not linked yet
        write_addr(&hal, p1.mac_addr, &self.mac);
        write_addr(&hal, p1.bssid, &[0; 6]);
        hal.write32_mask(REG_CR, p1.net_type_mask, NET_NO_LINK);
        hal.write16(p1.aid, 0);
        hal.write8(p1.bcn_ctrl, BIT_EN_BCN_FUNCTION as u8);
        // port 0: the AP vif's address (start_ap sets BSSID, net type and BCN_CTRL)
        write_addr(&hal, p0.mac_addr, &ap_mac);
        write_addr(&hal, p0.bssid, &[0; 6]);
        hal.write32_mask(REG_CR, p0.net_type_mask, NET_NO_LINK);
        hal.write8(p0.bcn_ctrl, BIT_EN_BCN_FUNCTION as u8);
        hal.rcr &= !(BIT_CBSSID_BCN | BIT_CBSSID_DATA);
        let rcr = hal.rcr;
        hal.write32(REG_RCR, rcr);
        if hal.error_count() != before {
            return Err(Error::Usb("register access failed during enable_concurrent".into()));
        }
        drop(hal);
        *self.ports.ap_mac.lock().unwrap() = Some(ap_mac);
        self.ports.sta_port.store(1, Ordering::Relaxed);
        Ok(ap_mac)
    }

    /// The AP's address: the dongle MAC, or the second address in concurrent mode.
    pub fn ap_mac_addr(&self) -> [u8; 6] {
        self.ports.ap_mac().unwrap_or(self.mac)
    }

    /// Concurrent mode is on (station on port 1).
    pub fn is_concurrent(&self) -> bool {
        self.ports.sta_port() == 1
    }

    /// `set_bssid` for the station on port 1 (rtw_vif_port_config PORT_SET_BSSID |
    /// PORT_SET_NET_TYPE on the station vif): BSSID1 and the port-1 net type. The RX BSSID
    /// check stays off (the AP on port 0 needs frames from its own BSS too).
    pub(crate) fn set_bssid_port1(&self, bssid: Option<[u8; 6]>) -> Result<()> {
        let hal = self.hal.lock().unwrap();
        let before = hal.error_count();
        let p = PORTS[1];
        write_addr(&hal, p.bssid, &bssid.unwrap_or([0; 6]));
        let nt = if bssid.is_some() { NET_MGD_LINKED } else { NET_NO_LINK };
        hal.write32_mask(REG_CR, p.net_type_mask, nt);
        if bssid.is_none() {
            hal.write16(p.aid, 0);
        }
        if hal.error_count() != before {
            return Err(Error::Usb("register access failed during set_bssid (port 1)".into()));
        }
        Ok(())
    }

    /// Station AID for the station's port (PORT_SET_AID; used by the MAC for TIM / PS-Poll).
    pub fn set_sta_aid(&self, aid: u16) {
        let p = PORTS[self.ports.sta_port().min(1)];
        self.hal.lock().unwrap().write32_mask(p.aid, 0x7ff, (aid & 0x7ff) as u32);
    }

    /// Register snapshot of both ports for diagnostics: (MAC, BSSID, net type, BCN_CTRL, TSF).
    pub fn port_status(&self) -> [([u8; 6], [u8; 6], u8, u8, u64); 2] {
        let hal = self.hal.lock().unwrap();
        let cr = hal.read32(REG_CR);
        let rd = |a: u32| -> [u8; 6] { std::array::from_fn(|i| hal.read8(a + i as u32)) };
        let tsf = |a: u32| (hal.read32(a + 4) as u64) << 32 | hal.read32(a) as u64;
        std::array::from_fn(|i| {
            let p = PORTS[i];
            (
                rd(p.mac_addr),
                rd(p.bssid),
                ((cr & p.net_type_mask) >> p.net_type_mask.trailing_zeros()) as u8,
                hal.read8(p.bcn_ctrl),
                tsf(if i == 0 { REG_TSFTR } else { REG_TSFTR1 }),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ap_address_is_local_and_distinct() {
        let m = [0x00, 0xe0, 0x4c, 0x00, 0x00, 0x01];
        let a = ap_address(m);
        assert_eq!(a, [0x02, 0xe0, 0x4c, 0x00, 0x00, 0x01]);
        assert_ne!(a, m);
        assert_eq!(a[0] & 1, 0, "unicast");
        assert_eq!(ap_address(a), m);
    }

    #[test]
    fn port_table_matches_rtw88() {
        assert_eq!(PORTS[1].mac_addr, 0x700);
        assert_eq!(PORTS[1].bssid, 0x708);
        assert_eq!(PORTS[1].net_type_mask, 0xc0000);
        assert_eq!(PORTS[1].bcn_ctrl, REG_BCN_CTRL_CLINT0);
        assert_eq!(PORTS[0].bcn_ctrl, REG_BCN_CTRL);
        assert_eq!(PORTS[0].bssid, REG_BSSID);
    }
}
