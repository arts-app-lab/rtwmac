//! Getting a wedged adapter back without a replug.
//!
//! A wedged adapter does not answer vendor control transfers (seen once after a process
//! owning it was SIGKILLed). `open_healthy` probes it and escalates:
//!
//! 1. USBDeviceReEnumerate (nusb `reset`): port reset + re-enumeration, twice.
//! 2. Power-cycle the hub port, when the parent hub switches port power individually
//!    (ClearPortFeature / SetPortFeature PORT_POWER). Hubs with ganged switching (one
//!    power switch for all ports, e.g. the Genesys 05e3:0610 here) or none would cut other
//!    devices too, so they are left alone. Root ports of the Mac's own controllers cannot
//!    be power-switched from user space.
//! 3. Give up with `Error::Wedged` (replug needed).
//!
//! When the chip answers but power-on fails (half-initialised state), `Device::init` runs
//! rtw88's card-disable flow and powers on again.
//!
//! `RTWMAC_SIMULATE_WEDGE=N` makes the first N probes report "no answer" so the ladder can
//! be exercised on a healthy adapter.

use std::sync::atomic::{AtomicU32, Ordering};
use std::time::Duration;

use nusb::MaybeFuture;
use nusb::transfer::{ControlIn, ControlOut, ControlType, Recipient};

use crate::{Error, Result, USB_IDS};

static SIMULATED: AtomicU32 = AtomicU32::new(0);

/// One vendor register read (SYS_CFG 0xf0): does the chip answer control transfers?
fn chip_answers(dev: &nusb::Device) -> bool {
    if let Some(n) = std::env::var("RTWMAC_SIMULATE_WEDGE").ok().and_then(|v| v.parse::<u32>().ok()) {
        if SIMULATED.fetch_add(1, Ordering::Relaxed) < n {
            eprintln!("rtw-usb: (simulated) adapter does not answer");
            return false;
        }
    }
    dev.control_in(
        ControlIn { control_type: ControlType::Vendor, recipient: Recipient::Device, request: 0x05, value: 0x00f0, index: 0, length: 4 },
        Duration::from_millis(500),
    )
    .wait()
    .is_ok()
}

fn find_adapter() -> Option<nusb::DeviceInfo> {
    nusb::list_devices().wait().ok()?.find(|d| USB_IDS.contains(&(d.vendor_id(), d.product_id())))
}

/// Wait up to `t` for the adapter to (re)appear and answer.
fn reopen(t: Duration) -> Option<nusb::Device> {
    let deadline = std::time::Instant::now() + t;
    while std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(250));
        if let Some(d) = find_adapter().and_then(|i| i.open().wait().ok()) {
            if chip_answers(&d) {
                return Some(d);
            }
            return None;
        }
    }
    None
}

pub(crate) fn open_healthy(info: nusb::DeviceInfo) -> Result<nusb::Device> {
    let dev = info.open().wait()?;
    if chip_answers(&dev) {
        return Ok(dev);
    }
    let mut dev = Some(dev);
    for attempt in 1..=2 {
        eprintln!("rtw-usb: adapter not responding; re-enumerating it (attempt {attempt})");
        if let Some(d) = dev.take() {
            let _ = d.reset().wait();
        } else if let Some(d) = find_adapter().and_then(|i| i.open().wait().ok()) {
            let _ = d.reset().wait();
        }
        if let Some(d) = reopen(Duration::from_secs(4)) {
            eprintln!("rtw-usb: adapter answers again after re-enumeration");
            return Ok(d);
        }
    }
    if let Some(i) = find_adapter() {
        match hub_port(&i) {
            Some(hp) if hp.individual_power => {
                eprintln!("rtw-usb: power-cycling hub {:04x}:{:04x} port {}", hp.hub_vid, hp.hub_pid, hp.port);
                match hp.power_cycle(Duration::from_millis(1500)) {
                    Ok(()) => {
                        if let Some(d) = reopen(Duration::from_secs(6)) {
                            eprintln!("rtw-usb: adapter answers again after the port power cycle");
                            return Ok(d);
                        }
                    }
                    Err(e) => eprintln!("rtw-usb: port power cycle failed: {e}"),
                }
            }
            Some(hp) => eprintln!(
                "rtw-usb: hub {:04x}:{:04x} has no per-port power switching; not power-cycling (would cut its other ports)",
                hp.hub_vid, hp.hub_pid
            ),
            None => eprintln!("rtw-usb: adapter is not behind a hub we can control (root port)"),
        }
    }
    Err(Error::Wedged("no answer to control transfers even after re-enumeration; unplug and replug it".into()))
}

/// The hub port an adapter is plugged into.
#[derive(Debug)]
pub struct HubPort {
    pub hub_vid: u16,
    pub hub_pid: u16,
    pub port: u8,
    pub ports: u8,
    /// wHubCharacteristics logical power switching mode == individual port power switching.
    pub individual_power: bool,
    /// wPortStatus of the adapter's port (bit 8 = powered, bit 0 = connected).
    pub port_status: u16,
    hub: nusb::Device,
}

const PORT_POWER: u16 = 8;

impl HubPort {
    fn port_feature(&self, set: bool, feature: u16) -> std::result::Result<(), nusb::transfer::TransferError> {
        self.hub
            .control_out(
                ControlOut {
                    control_type: ControlType::Class,
                    recipient: Recipient::Other,
                    request: if set { 3 } else { 1 },
                    value: feature,
                    index: self.port as u16,
                    data: &[],
                },
                Duration::from_millis(500),
            )
            .wait()
    }

    /// SetPortFeature(PORT_RESET) on the adapter's port: the hub resets just that port and
    /// the host sees the device drop off and enumerate again (like a replug, without power
    /// loss).
    pub fn reset_port(&self) -> Result<()> {
        self.port_feature(true, 4).map_err(|e| Error::Usb(format!("SetPortFeature(PORT_RESET): {e}")))
    }

    /// Port power off for `off`, then on again (needs individual power switching).
    pub fn power_cycle(&self, off: Duration) -> Result<()> {
        if !self.individual_power {
            return Err(Error::InvalidArgument("hub has no per-port power switching".into()));
        }
        self.port_feature(false, PORT_POWER).map_err(|e| Error::Usb(format!("ClearPortFeature(PORT_POWER): {e}")))?;
        std::thread::sleep(off);
        self.port_feature(true, PORT_POWER).map_err(|e| Error::Usb(format!("SetPortFeature(PORT_POWER): {e}")))
    }
}

/// The parent hub of `adapter` and its port, if it is a hub we can open (not a root port).
pub fn hub_port(adapter: &nusb::DeviceInfo) -> Option<HubPort> {
    let chain = adapter.port_chain();
    let (&port, up) = chain.split_last()?;
    if up.is_empty() {
        return None;
    }
    let info = nusb::list_devices().wait().ok()?.find(|h| h.bus_id() == adapter.bus_id() && h.port_chain() == up && h.class() == 9)?;
    let hub = info.open().wait().ok()?;
    let desc = hub
        .control_in(
            ControlIn { control_type: ControlType::Class, recipient: Recipient::Device, request: 6, value: 0x2900, index: 0, length: 16 },
            Duration::from_millis(500),
        )
        .wait()
        .ok()?;
    if desc.len() < 5 {
        return None;
    }
    let chars = u16::from_le_bytes([desc[3], desc[4]]);
    let st = hub
        .control_in(
            ControlIn { control_type: ControlType::Class, recipient: Recipient::Other, request: 0, value: 0, index: port as u16, length: 4 },
            Duration::from_millis(500),
        )
        .wait()
        .ok()?;
    Some(HubPort {
        hub_vid: info.vendor_id(),
        hub_pid: info.product_id(),
        port,
        ports: desc[2],
        individual_power: chars & 3 == 1,
        port_status: st.get(..2).map(|b| u16::from_le_bytes([b[0], b[1]])).unwrap_or(0),
        hub,
    })
}
