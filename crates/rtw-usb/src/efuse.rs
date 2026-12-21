// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
// Copyright(c) 2024  Realtek Corporation
//
// Efuse read and parse. Port of rtw88 efuse.c plus rtw88xxa_read_efuse()
// (rtw88xxa.c) and the generic fixups in rtw_chip_efuse_info_setup() (main.c).

use crate::regs::*;
use crate::usb::{Usb, udelay};
use crate::{Error, Result};

pub const PHY_EFUSE_SIZE: usize = 512;
pub const LOG_EFUSE_SIZE: usize = 512;

/// Parsed efuse contents relevant to the 8821A.
#[derive(Clone, Debug)]
pub struct Efuse {
    pub log_map: Vec<u8>,
    pub mac_addr: [u8; 6],
    pub crystal_cap: u8,
    pub pa_type_2g: u8,
    pub pa_type_5g: u8,
    pub lna_type_2g: u8,
    pub lna_type_5g: u8,
    pub rf_board_option: u8,
    pub bt_setting: u8,
    pub channel_plan: u8,
    pub thermal_meter: u8,
    pub tx_bb_swing_setting_2g: u8,
    pub tx_bb_swing_setting_5g: u8,
    pub ext_pa_2g: bool,
    pub ext_lna_2g: bool,
    pub ext_pa_5g: bool,
    pub ext_lna_5g: bool,
    /// btcoex as derived from the board option (used for the phy condition).
    pub btcoex_board: bool,
}

fn efuse_grant(usb: &Usb, on: bool) {
    if on {
        usb.write8(REG_EFUSE_ACCESS, EFUSE_ACCESS_ON as u8);
        usb.write16_set(REG_SYS_FUNC_EN, BIT_FEN_ELDR);
        usb.write16_set(REG_SYS_CLKR, BIT_LOADER_CLK_EN | BIT_ANA8M);
    } else {
        usb.write8(REG_EFUSE_ACCESS, EFUSE_ACCESS_OFF as u8);
    }
}

/// rtw_dump_physical_efuse_map
pub fn dump_physical(usb: &Usb) -> Result<Vec<u8>> {
    let mut map = vec![0u8; PHY_EFUSE_SIZE];
    efuse_grant(usb, true);
    // switch_efuse_bank: wifi bank 0
    usb.write32_mask(REG_LDO_EFUSE_CTRL, BIT_MASK_EFUSE_BANK_SEL, 0);

    let mut ctl = usb.read32(REG_EFUSE_CTRL);
    for (addr, out) in map.iter_mut().enumerate() {
        ctl &= !(BIT_MASK_EF_DATA | BITS_EF_ADDR);
        ctl |= (addr as u32 & BIT_MASK_EF_ADDR) << BIT_SHIFT_EF_ADDR;
        usb.write32(REG_EFUSE_CTRL, ctl & !BIT_EF_FLAG);
        let mut tries = 0;
        loop {
            udelay(1);
            ctl = usb.read32(REG_EFUSE_CTRL);
            if ctl & BIT_EF_FLAG != 0 {
                break;
            }
            tries += 1;
            if tries > 1000 {
                efuse_grant(usb, false);
                return Err(Error::Hw(format!("efuse read timeout at {addr}")));
            }
        }
        *out = (ctl & BIT_MASK_EF_DATA) as u8;
    }
    efuse_grant(usb, false);
    Ok(map)
}

/// rtw_dump_logical_efuse_map
pub fn logical_map(phy: &[u8]) -> Result<Vec<u8>> {
    let mut log = vec![0xffu8; LOG_EFUSE_SIZE];
    let phy_size = phy.len();
    let mut i = 0usize;
    while i + 1 < phy_size {
        let hdr1 = phy[i];
        let hdr2 = phy[i + 1];
        if hdr1 == 0xff || ((hdr1 & 0x1f) == 0xf && hdr2 == 0xff) {
            break;
        }
        let (blk, word_en);
        if (hdr1 & 0x1f) == 0xf {
            blk = (((hdr2 & 0xf0) >> 1) | ((hdr1 >> 5) & 0x07)) as usize;
            word_en = hdr2 & 0xf;
            i += 2;
        } else {
            blk = ((hdr1 & 0xf0) >> 4) as usize;
            word_en = hdr1 & 0xf;
            i += 1;
        }
        for w in 0..4 {
            if word_en & (1 << w) != 0 {
                continue;
            }
            let li = (blk << 3) + (w << 1);
            if i + 1 >= phy_size || li + 1 >= LOG_EFUSE_SIZE {
                return Err(Error::Hw("bad efuse map".into()));
            }
            log[li] = phy[i];
            log[li + 1] = phy[i + 1];
            i += 2;
        }
    }
    Ok(log)
}

impl Efuse {
    /// rtw88xxa_read_efuse + rtw_chip_efuse_info_setup fixups (8821AU layout).
    pub fn parse(log: Vec<u8>) -> Efuse {
        let m = &log;
        let ff0 = |v: u8| if v == 0xff { 0 } else { v };
        let mut crystal_cap = m[0xb9];
        if crystal_cap == 0xff {
            crystal_cap = 0x20;
        }
        let pa = ff0(m[0xbc]);
        let lna2 = ff0(m[0xbd]);
        let lna5 = ff0(m[0xbf]);
        let rf_board_option = ff0(m[0xc1]);
        let mut mac = [0u8; 6];
        mac.copy_from_slice(&m[0x107..0x10d]);
        Efuse {
            mac_addr: mac,
            crystal_cap,
            pa_type_2g: pa,
            pa_type_5g: pa,
            lna_type_2g: lna2,
            lna_type_5g: lna5,
            rf_board_option,
            bt_setting: m[0xc3],
            channel_plan: m[0xb8],
            thermal_meter: m[0xba],
            tx_bb_swing_setting_2g: ff0(m[0xc6]),
            tx_bb_swing_setting_5g: ff0(m[0xc7]),
            ext_pa_2g: pa & (1 << 4) != 0,
            ext_lna_2g: lna2 & (1 << 3) != 0,
            ext_pa_5g: pa & 1 != 0,
            ext_lna_5g: lna5 & (1 << 3) != 0,
            btcoex_board: (rf_board_option & 0xe0) == 0x20,
            log_map: log,
        }
    }

    /// struct rtw_txpwr_idx for `path` (42 bytes each, starting at 0x10).
    pub fn txpwr_idx(&self, path: usize) -> &[u8] {
        let off = 0x10 + path * 42;
        &self.log_map[off..off + 42]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logical_map_one_and_two_byte_headers() {
        let mut phy = vec![0xffu8; PHY_EFUSE_SIZE];
        // 1-byte header: block 1, word 0 only (word_en = 0b1110)
        phy[0] = 0x1e;
        phy[1] = 0xaa;
        phy[2] = 0xbb;
        // 2-byte header: block 0x21 (hdr1[7:5]=1, hdr2[7:4]=4), word 1 only (word_en=0b1101)
        phy[3] = 0x2f;
        phy[4] = 0x4d;
        phy[5] = 0x11;
        phy[6] = 0x22;
        let log = logical_map(&phy).unwrap();
        assert_eq!(&log[8..10], &[0xaa, 0xbb]);
        assert_eq!(&log[0x21 * 8 + 2..0x21 * 8 + 4], &[0x11, 0x22]);
    }
}
