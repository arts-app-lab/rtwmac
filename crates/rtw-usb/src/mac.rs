// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
// Copyright(c) 2024  Realtek Corporation
//
// MAC power sequencing, LLT and TRX FIFO setup. Port of parts of rtw88 mac.c
// and rtw88xxa.c (8051-firmware "legacy" path only).

use crate::regs::*;
use crate::tables::*;
use crate::tables_types::*;
use crate::usb::{Usb, mdelay, udelay};
use crate::{Error, Result};

const RTW_PWR_POLLING_CNT: u32 = 20000;

/// rtw_sub_pwr_seq_parser / rtw_pwr_seq_parser (USB interface only).
pub fn pwr_seq_parser(usb: &Usb, cut: u8, seq: &[&[PwrSeqCmd]]) -> Result<()> {
    let cut_mask: u8 = 1u8.wrapping_shl(cut as u32 + 1);
    for sub in seq {
        for c in sub.iter() {
            if c.cmd == PWR_CMD_END {
                break;
            }
            if c.intf_mask & PWR_INTF_USB_MSK == 0 || c.cut_mask & cut_mask == 0 {
                continue;
            }
            let offset = c.offset as u32;
            match c.cmd {
                PWR_CMD_WRITE => {
                    let mut v = usb.read8(offset);
                    v &= !c.mask;
                    v |= c.value & c.mask;
                    usb.write8(offset, v);
                }
                PWR_CMD_POLLING => {
                    let target = c.value & c.mask;
                    let mut ok = false;
                    for _ in 0..RTW_PWR_POLLING_CNT {
                        if usb.read8(offset) & c.mask == target {
                            ok = true;
                            break;
                        }
                        udelay(50);
                    }
                    if !ok {
                        return Err(Error::Hw(format!(
                            "pwr seq poll failed offset=0x{offset:x} mask=0x{:x} value=0x{:x}",
                            c.mask, c.value
                        )));
                    }
                }
                PWR_CMD_DELAY => {
                    if c.value == PWR_DELAY_US {
                        udelay(c.offset as u64);
                    } else {
                        mdelay(c.offset as u64);
                    }
                }
                PWR_CMD_READ => {}
                _ => return Err(Error::Hw("bad pwr seq cmd".into())),
            }
        }
    }
    Ok(())
}

/// rtw_mac_pre_system_cfg (8051 path)
fn pre_system_cfg(usb: &Usb) {
    usb.write8(REG_RSV_CTRL, 0);
    if usb.read32(REG_SYS_CFG1) & BIT_LDO != 0 {
        usb.write8(REG_LDO_SWR_CTRL, LDO_SEL as u8);
    } else {
        usb.write8(REG_LDO_SWR_CTRL, SPS_SEL as u8);
    }
}

/// rtw_mac_power_switch. Returns Ok(false) for -EALREADY.
fn power_switch(usb: &Usb, cut: u8, on: bool) -> Result<bool> {
    let cur_on = if usb.read8(REG_CR) == 0xea {
        false
    } else {
        usb.read8(REG_SYS_STATUS1 + 1) & 1 == 0
    };
    if on == cur_on {
        return Ok(false);
    }
    let seq: &[&[PwrSeqCmd]] = if on { &CARD_ENABLE_FLOW_8821A } else { &CARD_DISABLE_FLOW_8821A };
    pwr_seq_parser(usb, cut, seq)?;
    Ok(true)
}

/// rtw_mac_power_on (used before reading efuse)
pub fn mac_power_on(usb: &Usb, cut: u8) -> Result<()> {
    pre_system_cfg(usb);
    if !power_switch(usb, cut, true)? {
        power_switch(usb, cut, false)?;
        pre_system_cfg(usb);
        if !power_switch(usb, cut, true)? {
            return Err(Error::Hw("mac power on: still reports powered".into()));
        }
    }
    // __rtw_mac_init_system_cfg_legacy
    usb.write8(REG_CR, 0xff);
    mdelay(2);
    usb.write8(REG_HWSEQ_CTRL, 0x7f);
    mdelay(2);
    usb.write8_set(REG_SYS_CLKR, BIT_WAKEPAD_EN);
    usb.write16_clr(REG_GPIO_MUXCFG, BIT_EN_SIC);
    usb.write16(REG_CR, 0x2ff);
    Ok(())
}

pub fn mac_power_off(usb: &Usb, cut: u8) -> Result<()> {
    power_switch(usb, cut, false).map(|_| ())
}

/// rtw88xxa_llt_write
fn llt_write(usb: &Usb, address: u32, data: u32) -> Result<()> {
    usb.write32(REG_LLT_INIT, BIT_LLT_WRITE_ACCESS | (address << 8) | data);
    for _ in 0..=20 {
        if usb.read32_mask(REG_LLT_INIT, (1 << 31) | (1 << 30)) == 0 {
            return Ok(());
        }
    }
    Err(Error::Hw(format!("LLT write timeout at {address}")))
}

/// rtw88xxa_llt_init
pub fn llt_init(usb: &Usb, boundary: u32) -> Result<()> {
    let last = 255;
    for i in 0..boundary - 1 {
        llt_write(usb, i, i + 1)?;
    }
    llt_write(usb, boundary - 1, 0xff)?;
    for i in boundary..last {
        llt_write(usb, i, i + 1)?;
    }
    llt_write(usb, last, boundary)
}
