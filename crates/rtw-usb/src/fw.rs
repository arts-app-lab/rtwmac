// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
//
// 8051 ("legacy") firmware download. Port of the legacy path of rtw88 mac.c
// (__rtw_download_firmware_legacy) and __update_firmware_info_legacy (main.c).

use crate::regs::*;
use crate::usb::{Usb, mdelay};
use crate::{Error, Result};

const FW_HDR_LEGACY_SIZE: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FwVersion {
    pub version: u16,
    pub sub_version: u8,
    pub sub_index: u8,
}

impl std::fmt::Display for FwVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.version, self.sub_version, self.sub_index)
    }
}

pub fn parse_version(fw: &[u8]) -> Result<FwVersion> {
    if fw.len() <= FW_HDR_LEGACY_SIZE {
        return Err(Error::Firmware("firmware too short".into()));
    }
    let sig = u16::from_le_bytes([fw[0], fw[1]]);
    if sig & 0xfff0 != 0x2100 {
        return Err(Error::Firmware(format!("unexpected firmware signature 0x{sig:04x}")));
    }
    Ok(FwVersion {
        version: u16::from_le_bytes([fw[4], fw[5]]),
        sub_version: fw[6],
        sub_index: fw[7],
    })
}

fn wlan_cpu_enable(usb: &Usb, enable: bool) {
    if enable {
        usb.write8_set(REG_RSV_CTRL + 1, BIT_WLMCU_IOIF);
        usb.write8_set(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN);
    } else {
        usb.write8_clr(REG_SYS_FUNC_EN + 1, BIT_FEN_CPUEN);
        usb.write8_clr(REG_RSV_CTRL + 1, BIT_WLMCU_IOIF);
    }
}

fn en_download_firmware_legacy(usb: &Usb, en: bool) {
    if en {
        wlan_cpu_enable(usb, false);
        wlan_cpu_enable(usb, true);
        usb.write8_set(REG_MCUFW_CTRL, BIT_MCUFWDL_EN);
        let mut ready = false;
        for _ in 0..10 {
            if usb.read8(REG_MCUFW_CTRL) as u32 & BIT_MCUFWDL_EN != 0 {
                ready = true;
                break;
            }
            usb.write8_set(REG_MCUFW_CTRL, BIT_MCUFWDL_EN);
            mdelay(20);
        }
        if !ready {
            eprintln!("rtw-usb: failed to check fw download ready");
        }
        usb.write32_clr(REG_MCUFW_CTRL, BIT_ROM_DLEN);
    } else {
        usb.write8_clr(REG_MCUFW_CTRL, BIT_MCUFWDL_EN);
    }
}

fn download_firmware_legacy(usb: &Usb, fw: &[u8]) -> Result<()> {
    let data = &fw[FW_HDR_LEGACY_SIZE..];
    usb.write8_set(REG_MCUFW_CTRL, BIT_FWDL_CHK_RPT);
    for (page, chunk) in data.chunks(DLFW_PAGE_SIZE_LEGACY as usize).enumerate() {
        if !usb.write_firmware_page(page as u32, chunk) {
            return Err(Error::Firmware(format!("firmware page {page} write failed")));
        }
    }
    if !usb.check_hw_ready(REG_MCUFW_CTRL, BIT_FWDL_CHK_RPT, 1) {
        return Err(Error::Firmware("download checksum report not set".into()));
    }
    Ok(())
}

fn download_firmware_validate_legacy(usb: &Usb) -> Result<()> {
    let mut v = usb.read32(REG_MCUFW_CTRL);
    v |= BIT_MCUFWDL_RDY;
    v &= !BIT_WINTINI_RDY;
    usb.write32(REG_MCUFW_CTRL, v);

    wlan_cpu_enable(usb, false);
    wlan_cpu_enable(usb, true);

    for _ in 0..10 {
        let v = usb.read32(REG_MCUFW_CTRL);
        if v & FW_READY_LEGACY == FW_READY_LEGACY {
            return Ok(());
        }
        mdelay(20);
    }
    Err(Error::Firmware(format!(
        "firmware did not become ready (MCUFW_CTRL=0x{:08x})",
        usb.read32(REG_MCUFW_CTRL)
    )))
}

/// __rtw_download_firmware_legacy
pub fn download(usb: &Usb, fw: &[u8]) -> Result<()> {
    parse_version(fw)?;
    en_download_firmware_legacy(usb, true);
    let r = download_firmware_legacy(usb, fw);
    en_download_firmware_legacy(usb, false);
    r?;
    download_firmware_validate_legacy(usb)
}

// ---- H2C (host to card) commands: rtw_fw_send_h2c_command and friends (fw.c) ----

pub const H2C_CMD_MEDIA_STATUS_RPT: u8 = 0x01;
pub const H2C_CMD_RA_INFO: u8 = 0x40;
pub const H2C_CMD_RSSI_MONITOR: u8 = 0x42;

/// C2H ids (enum rtw_c2h_cmd_id)
pub const C2H_RA_RPT: u8 = 0x0c;

/// rtw_fw_send_h2c_command: 8-byte command through the 4 HMEBOX mailboxes.
/// `box_num` is the rotating mailbox index (rtwdev->h2c.last_box_num).
pub fn send_h2c(usb: &Usb, box_num: &mut u8, h2c: [u8; 8]) -> Result<()> {
    let b = *box_num;
    let (box_reg, box_ex_reg) = match b {
        0 => (REG_HMEBOX0, REG_HMEBOX0_EX),
        1 => (REG_HMEBOX1, REG_HMEBOX1_EX),
        2 => (REG_HMEBOX2, REG_HMEBOX2_EX),
        _ => (REG_HMEBOX3, REG_HMEBOX3_EX),
    };
    // read_poll_timeout_atomic(!(HMETFR >> box & 1), 100 us, 3 ms)
    let mut free = false;
    for _ in 0..30 {
        if (usb.read8(REG_HMETFR) >> b) & 1 == 0 {
            free = true;
            break;
        }
        crate::usb::udelay(100);
    }
    if !free {
        return Err(Error::Firmware("failed to send h2c command (mailbox busy)".into()));
    }
    usb.write32(box_ex_reg, u32::from_le_bytes([h2c[4], h2c[5], h2c[6], h2c[7]]));
    usb.write32(box_reg, u32::from_le_bytes([h2c[0], h2c[1], h2c[2], h2c[3]]));
    *box_num = (b + 1) % 4;
    Ok(())
}

/// rtw_fw_media_status_report
pub fn media_status_rpt(mac_id: u8, connect: bool) -> [u8; 8] {
    let w0 = H2C_CMD_MEDIA_STATUS_RPT as u32 | (connect as u32) << 8 | (mac_id as u32) << 16;
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&w0.to_le_bytes());
    h
}

pub struct RaInfo {
    pub mac_id: u8,
    pub rate_id: u8,
    pub init_ra_lv: u8,
    pub sgi: bool,
    pub bw_mode: u8,
    pub ldpc: bool,
    pub no_update: bool,
    pub vht_en: u8,
    pub ra_mask: u32,
}

/// rtw_fw_send_ra_info (the low 32 bits of the mask; RA_INFO_HI is 8814A only)
pub fn ra_info(r: &RaInfo) -> [u8; 8] {
    let w0 = H2C_CMD_RA_INFO as u32
        | (r.mac_id as u32) << 8
        | (r.rate_id as u32 & 0x1f) << 16
        | (r.init_ra_lv as u32 & 0x3) << 21
        | (r.sgi as u32) << 23
        | (r.bw_mode as u32 & 0x3) << 24
        | (r.ldpc as u32) << 26
        | (r.no_update as u32) << 27
        | (r.vht_en as u32 & 0x3) << 28
        | 1 << 30; // DIS_PT
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&w0.to_le_bytes());
    h[4..].copy_from_slice(&r.ra_mask.to_le_bytes());
    h
}

/// rtw_fw_send_rssi_info
pub fn rssi_info(mac_id: u8, rssi: u8, stbc: bool) -> [u8; 8] {
    let w0 = H2C_CMD_RSSI_MONITOR as u32 | (mac_id as u32) << 8 | (rssi as u32) << 24;
    let w1 = (stbc as u32) << 1;
    let mut h = [0u8; 8];
    h[..4].copy_from_slice(&w0.to_le_bytes());
    h[4..].copy_from_slice(&w1.to_le_bytes());
    h
}
