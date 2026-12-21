//! LAN services for access-point mode: a small DHCP server (RFC 2131/2132),
//! a tiny gateway responder (ARP per RFC 826, ICMP echo per RFC 792) and the
//! packet helpers they share.
//!
//! Everything here is pure: frames in, frames out. No I/O, no clocks (callers
//! pass `Instant`s), no unsafe.

#![forbid(unsafe_code)]

pub mod dhcp;
pub mod gw;
pub mod pkt;

use std::time::Instant;

pub use dhcp::Dhcp;
pub use gw::Gateway;

/// An Ethernet MAC address.
pub type MacAddr = [u8; 6];

/// DHCP server plus optional gateway responder, for the daemon's convenience.
#[derive(Debug, Clone)]
pub struct Lan {
    pub dhcp: Dhcp,
    /// Answers ARP/ping for the gateway address when no macOS interface does.
    pub gw: Option<Gateway>,
}

impl Lan {
    pub fn new(dhcp: Dhcp, gw: Option<Gateway>) -> Lan {
        Lan { dhcp, gw }
    }

    /// Feed one received Ethernet II frame; returns the frames to transmit.
    pub fn handle(&mut self, eth: &[u8], now: Instant) -> Vec<Vec<u8>> {
        if pkt::is_dhcp_client_packet(eth) {
            return self.dhcp.handle(eth, now).into_iter().collect();
        }
        self.gw.as_ref().and_then(|g| g.handle(eth)).into_iter().collect()
    }
}

#[cfg(test)]
mod testdata;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testdata::{IPHONE_DISCOVER, PING_REQUEST};

    #[test]
    fn lan_dispatches_dhcp_and_gateway() {
        let mac = [0x02, 0x00, 0x00, 0x00, 0x50, 0x01];
        let dhcp = Dhcp::default_subnet(mac);
        let gw = Gateway::new(mac, dhcp.server_ip());
        let mut lan = Lan::new(dhcp, Some(gw));
        let now = Instant::now();
        assert_eq!(lan.handle(&IPHONE_DISCOVER, now).len(), 1);
        assert_eq!(lan.handle(&PING_REQUEST, now).len(), 1);
        assert!(lan.handle(&[0u8; 60], now).is_empty());
        lan.gw = None;
        assert!(lan.handle(&PING_REQUEST, now).is_empty());
    }
}
