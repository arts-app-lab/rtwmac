// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
//
// USB transport: vendor control register access and firmware page writes.
// Port of the register-access half of rtw88 usb.c.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::time::Duration;

use nusb::MaybeFuture;
use nusb::transfer::{ControlIn, ControlOut, ControlType, Recipient};

use crate::regs::*;

const RTW_USB_CMD_REQ: u8 = 0x05;
const CTRL_TIMEOUT: Duration = Duration::from_millis(1000);

/// Control-transfer health, shared with the Device (lock-free reads).
#[derive(Default)]
pub struct UsbHealth {
    /// Failed control transfers so far (sticky).
    pub errors: AtomicU32,
    /// Failures since the last successful control transfer.
    pub consecutive: AtomicU32,
    /// The device is gone (a transfer reported "disconnected", or `mark_gone`).
    /// Further control transfers fail immediately instead of timing out.
    pub gone: AtomicBool,
    /// Control transfers keep timing out: the chip's USB side is wedged. Further
    /// transfers fail immediately.
    pub wedged: AtomicBool,
    /// H2C commands in a row the firmware did not take (mailbox stayed busy).
    pub h2c_consecutive: AtomicU32,
}

/// Consecutive control-transfer failures after which the chip counts as wedged.
pub const WEDGE_AFTER: u32 = 4;

/// Register access over the default control endpoint.
pub struct Usb {
    dev: nusb::Device,
    pub health: Arc<UsbHealth>,
}

impl Usb {
    pub fn new(dev: nusb::Device) -> Self {
        Usb { dev, health: Arc::new(UsbHealth::default()) }
    }

    fn dead(&self) -> bool {
        self.health.gone.load(Ordering::Relaxed) || self.health.wedged.load(Ordering::Relaxed)
    }

    fn note_ok(&self) {
        self.health.consecutive.store(0, Ordering::Relaxed);
    }

    pub fn device(&self) -> &nusb::Device {
        &self.dev
    }

    /// Number of failed control transfers so far (sticky).
    pub fn error_count(&self) -> u32 {
        self.health.errors.load(Ordering::Relaxed)
    }

    fn note_err(&self, what: &str, addr: u32, e: &nusb::transfer::TransferError) {
        let h = &self.health;
        let n = h.errors.fetch_add(1, Ordering::Relaxed);
        if n < 8 {
            eprintln!("rtw-usb: {what} 0x{addr:04x} failed: {e:?}");
        }
        if matches!(e, nusb::transfer::TransferError::Disconnected) {
            if !h.gone.swap(true, Ordering::Relaxed) {
                eprintln!("rtw-usb: device disconnected");
            }
        } else if h.consecutive.fetch_add(1, Ordering::Relaxed) + 1 >= WEDGE_AFTER && !h.wedged.swap(true, Ordering::Relaxed) {
            eprintln!("rtw-usb: {WEDGE_AFTER} control transfers in a row failed: chip wedged");
        }
    }

    fn read(&self, addr: u32, len: u16) -> u32 {
        if self.dead() {
            self.health.errors.fetch_add(1, Ordering::Relaxed);
            return 0;
        }
        let r = self
            .dev
            .control_in(
                ControlIn {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request: RTW_USB_CMD_REQ,
                    value: addr as u16,
                    index: 0,
                    length: len,
                },
                CTRL_TIMEOUT,
            )
            .wait();
        match r {
            Ok(v) => {
                self.note_ok();
                let mut b = [0u8; 4];
                let n = v.len().min(4);
                b[..n].copy_from_slice(&v[..n]);
                u32::from_le_bytes(b)
            }
            Err(e) => {
                self.note_err("read", addr, &e);
                0
            }
        }
    }

    pub fn write_bytes(&self, addr: u32, data: &[u8]) -> bool {
        if self.dead() {
            self.health.errors.fetch_add(1, Ordering::Relaxed);
            return false;
        }
        let r = self
            .dev
            .control_out(
                ControlOut {
                    control_type: ControlType::Vendor,
                    recipient: Recipient::Device,
                    request: RTW_USB_CMD_REQ,
                    value: addr as u16,
                    index: 0,
                    data,
                },
                CTRL_TIMEOUT,
            )
            .wait();
        match r {
            Ok(()) => {
                self.note_ok();
                true
            }
            Err(e) => {
                self.note_err("write", addr, &e);
                false
            }
        }
    }

    pub fn read8(&self, addr: u32) -> u8 {
        self.read(addr, 1) as u8
    }
    pub fn read16(&self, addr: u32) -> u16 {
        self.read(addr, 2) as u16
    }
    pub fn read32(&self, addr: u32) -> u32 {
        self.read(addr, 4)
    }
    pub fn write8(&self, addr: u32, v: u8) {
        self.write_bytes(addr, &[v]);
    }
    pub fn write16(&self, addr: u32, v: u16) {
        self.write_bytes(addr, &v.to_le_bytes());
    }
    pub fn write32(&self, addr: u32, v: u32) {
        self.write_bytes(addr, &v.to_le_bytes());
    }

    pub fn write8_set(&self, addr: u32, bits: u32) {
        let v = self.read8(addr);
        self.write8(addr, v | bits as u8);
    }
    pub fn write8_clr(&self, addr: u32, bits: u32) {
        let v = self.read8(addr);
        self.write8(addr, v & !(bits as u8));
    }
    pub fn write16_set(&self, addr: u32, bits: u32) {
        let v = self.read16(addr);
        self.write16(addr, v | bits as u16);
    }
    pub fn write16_clr(&self, addr: u32, bits: u32) {
        let v = self.read16(addr);
        self.write16(addr, v & !(bits as u16));
    }
    pub fn write32_set(&self, addr: u32, bits: u32) {
        let v = self.read32(addr);
        self.write32(addr, v | bits);
    }
    pub fn write32_clr(&self, addr: u32, bits: u32) {
        let v = self.read32(addr);
        self.write32(addr, v & !bits);
    }

    /// rtw_write32_mask: data is shifted to the mask's lowest set bit.
    pub fn write32_mask(&self, addr: u32, mask: u32, data: u32) {
        if mask == 0xffff_ffff {
            self.write32(addr, data);
            return;
        }
        let shift = mask.trailing_zeros();
        let orig = self.read32(addr);
        self.write32(addr, (orig & !mask) | ((data << shift) & mask));
    }

    pub fn write8_mask(&self, addr: u32, mask: u32, data: u32) {
        let shift = mask.trailing_zeros();
        let orig = self.read8(addr) as u32;
        self.write8(addr, ((orig & !mask) | ((data << shift) & mask)) as u8);
    }

    pub fn read32_mask(&self, addr: u32, mask: u32) -> u32 {
        let shift = mask.trailing_zeros();
        (self.read32(addr) & mask) >> shift
    }

    /// check_hw_ready (util.c)
    pub fn check_hw_ready(&self, addr: u32, mask: u32, target: u32) -> bool {
        for _ in 0..1000 {
            if self.read32_mask(addr, mask) == target {
                return true;
            }
            udelay(10);
        }
        false
    }

    /// rtw_usb_write_firmware_page: vendor writes of up to 196 bytes at
    /// FW_START_ADDR_LEGACY within the selected 4 KiB page.
    pub fn write_firmware_page(&self, page: u32, data: &[u8]) -> bool {
        self.write32_mask(REG_MCUFW_CTRL, BIT_ROM_PGE, page);
        let mut addr = FW_START_ADDR_LEGACY;
        let mut rest = data;
        while !rest.is_empty() {
            let n = if rest.len() >= 196 {
                196
            } else if rest.len() >= 8 {
                8
            } else {
                1
            };
            if !self.write_bytes(addr, &rest[..n]) {
                return false;
            }
            addr += n as u32;
            rest = &rest[n..];
        }
        true
    }
}

pub fn udelay(us: u64) {
    // Control transfers already take ~100 us or more; only sleep for longer delays.
    if us >= 50 {
        std::thread::sleep(Duration::from_micros(us));
    }
}

pub fn mdelay(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}
