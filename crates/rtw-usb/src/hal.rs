// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
// Copyright(c) 2024  Realtek Corporation
//
// Chip bring-up for RTL8821AU/8811AU. Port of rtw88xxa_power_on() and helpers
// (rtw88xxa.c), rtw_chip_parameter_setup()/rtw_core_start() (main.c),
// rtw_set_trx_fifo_info() (mac.c) and the USB interface config (usb.c).

use std::ops::Deref;

use crate::efuse::Efuse;
use crate::mac;
use crate::regs::*;
use crate::tables::RTW8821A_MAC;
use crate::usb::{Usb, mdelay, udelay};
use crate::phy::TableKind;
use crate::{Error, Result};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Band {
    G2,
    G5,
}

/// enum rtw_dma_mapping
pub const DMA_MAPPING_EXTRA: u8 = 0;
pub const DMA_MAPPING_LOW: u8 = 1;
pub const DMA_MAPPING_NORMAL: u8 = 2;
pub const DMA_MAPPING_HIGH: u8 = 3;

/// struct rtw_rqpn: vo, vi, be, bk, mg, hi
#[derive(Clone, Copy, Debug)]
pub struct Rqpn {
    pub vo: u8,
    pub vi: u8,
    pub be: u8,
    pub bk: u8,
    pub mg: u8,
    pub hi: u8,
}

/// rqpn_table_8821a, indexed by number of bulk-out endpoints.
pub const RQPN_TABLE_8821A: [Rqpn; 5] = {
    use self::{DMA_MAPPING_EXTRA as E, DMA_MAPPING_HIGH as H, DMA_MAPPING_LOW as L, DMA_MAPPING_NORMAL as N};
    [
        Rqpn { vo: N, vi: N, be: L, bk: L, mg: E, hi: H },
        Rqpn { vo: N, vi: N, be: L, bk: L, mg: E, hi: H },
        Rqpn { vo: H, vi: H, be: N, bk: N, mg: H, hi: H },
        Rqpn { vo: H, vi: N, be: L, bk: L, mg: H, hi: H },
        Rqpn { vo: N, vi: N, be: L, bk: L, mg: E, hi: H },
    ]
};

/// page_table_8821a: hq, nq, lq, exq, gapq
const PAGE_TABLE_8821A: [[u32; 5]; 5] = [
    [0, 0, 0, 0, 0],
    [0, 0, 0, 0, 0],
    [8, 0, 0, 0, 1],
    [8, 0, 8, 0, 1],
    [8, 0, 8, 4, 1],
];

const TXFF_SIZE: u32 = 65536;
const RXFF_SIZE: u32 = 16128;
const PAGE_SIZE: u32 = 256;
pub const RSVD_DRV_PG_NUM: u32 = 8;
pub const USB_TX_AGG_DESC_NUM: u32 = 6;

pub struct Hal {
    pub usb: Usb,
    pub cut: u8,
    pub rf_path_num: u8,
    pub efuse: Efuse,
    pub btcoex: bool,
    pub bulkout_num: u8,
    pub high_speed: bool,
    pub band: Band,
    pub channel: u8,
    pub phy_cond: u32,
    pub phy_cond2: u32,
    pub rcr: u32,
    pub tx_pwr_tbl: [u8; 0x54],
    /// hal->current_band_width
    pub bw: crate::Bandwidth,
    /// hal->cch_by_bw: center channel per bandwidth (20/40/80)
    pub cch_by_bw: [u8; 3],
    /// power-by-rate offsets and regulatory limits
    pub txpwr: crate::power::TxPwrTables,
    pub pwrtrk: crate::calib::PwrTrack,
    pub dm: crate::dig::DmInfo,
    pub last_iqk: Option<crate::calib::IqkResult>,
    /// rtwdev->h2c.last_box_num
    pub h2c_box: u8,
}

impl Deref for Hal {
    type Target = Usb;
    fn deref(&self) -> &Usb {
        &self.usb
    }
}

impl Hal {
    /// rtw_chip_parameter_setup + rtw_chip_efuse_info_setup (without the
    /// firmware download that rtw88 does there) + rtw_chip_board_info_setup.
    pub fn probe(usb: Usb, bulkout_num: u8, high_speed: bool) -> Result<Hal> {
        let chip_version = usb.read32(REG_SYS_CFG1);
        if usb.error_count() > 0 {
            return Err(Error::Usb("register read failed".into()));
        }
        let cut = ((chip_version >> 12) & 0xf) as u8;
        let rf_path_num = if chip_version & BIT_RF_TYPE_ID != 0 { 2 } else { 1 };

        mac::mac_power_on(&usb, cut)?;
        let phy = crate::efuse::dump_physical(&usb)?;
        let log = crate::efuse::logical_map(&phy)?;
        let efuse = Efuse::parse(log);
        mac::mac_power_off(&usb, cut)?;

        let mut hal = Hal {
            usb,
            cut,
            rf_path_num,
            btcoex: efuse.btcoex_board,
            efuse,
            bulkout_num,
            high_speed,
            band: Band::G2,
            channel: 1,
            phy_cond: 0,
            phy_cond2: 0,
            rcr: BIT_APP_FCS
                | BIT_APP_MIC
                | BIT_APP_ICV
                | BIT_PKTCTL_DLEN
                | BIT_HTC_LOC_CTRL
                | BIT_APP_PHYSTS
                | BIT_AB
                | BIT_AM
                | BIT_APM
                | BIT_VHT_DACK,
            tx_pwr_tbl: [0; 0x54],
            bw: crate::Bandwidth::Bw20,
            cch_by_bw: [1; 3],
            txpwr: crate::power::TxPwrTables::new(),
            pwrtrk: Default::default(),
            dm: Default::default(),
            last_iqk: None,
            h2c_box: 0,
        };
        hal.setup_phy_cond();
        Ok(hal)
    }

    fn reset_8051(&self) {
        self.write8_clr(REG_RSV_CTRL, 1 << 1);
        self.write8_clr(REG_RSV_CTRL + 1, 1 << 0);
        let v = self.read8(REG_SYS_FUNC_EN + 1);
        self.write8(REG_SYS_FUNC_EN + 1, v & !(1 << 2));
        self.write8_clr(REG_RSV_CTRL, 1 << 1);
        self.write8_set(REG_RSV_CTRL + 1, 1 << 0);
        self.write8(REG_SYS_FUNC_EN + 1, v | (1 << 2));
    }

    /// rtw88xxau_hw_reset
    fn hw_reset(&self) {
        if self.read8(REG_MCUFW_CTRL) as u32 & BIT_RAM_DL_SEL == 0 {
            return;
        }
        self.reset_8051();
        self.write8(REG_MCUFW_CTRL, 0);
        self.write32_set(REG_FPGA0_XCD_RF_PARA, 1 << 6);
        self.write8_clr(REG_SYS_FUNC_EN, (1 << 0) | (1 << 1));
        self.write8(REG_RF_CTRL, 0);
        self.write16(REG_CR, 0);
        self.write8_set(REG_APS_FSMCO + 1, APS_FSMCO_MAC_OFF >> 8);
        let mut v = 0u8;
        let mut ok = false;
        for _ in 0..100 {
            v = self.read8(REG_APS_FSMCO + 1);
            if v as u32 & (APS_FSMCO_MAC_OFF >> 8) == 0 {
                ok = true;
                break;
            }
            udelay(50);
        }
        if !ok {
            eprintln!("rtw-usb: hw_reset: timed out waiting for 0x5[1]");
        }
        v |= (APS_FSMCO_MAC_ENABLE >> 8) as u8;
        self.write8(REG_APS_FSMCO + 1, v);
        self.write8_clr(REG_SYS_FUNC_EN + 1, (1 << 4) | (1 << 7));
        self.write8_set(REG_SYS_FUNC_EN + 1, (1 << 4) | (1 << 7));
    }

    /// rtw88xxau_init_power_on
    fn init_power_on(&self) -> Result<()> {
        mac::pwr_seq_parser(&self.usb, self.cut, &crate::tables::CARD_ENABLE_FLOW_8821A)?;
        self.write16(REG_CR, 0);
        let v = BIT_HCI_TXDMA_EN
            | BIT_HCI_RXDMA_EN
            | BIT_TXDMA_EN
            | BIT_RXDMA_EN
            | BIT_PROTOCOL_EN
            | BIT_SCHEDULE_EN
            | BIT_MAC_SEC_EN
            | BIT_32K_CAL_TMR_EN;
        self.write16_set(REG_CR, v);
        if self.read8(REG_SYS_CFG1 + 3) & 1 != 0 {
            self.write8_set(REG_LDO_SWR_CTRL, 1 << 6);
        }
        Ok(())
    }

    /// rtw88xxa_power_off: leave the chip in card-disabled state so the next open starts clean.
    /// The caller must have stopped bulk RX/TX first (rtw_hci_stop).
    pub fn power_off(&self) -> Result<()> {
        let reg_cr = self.read8(REG_CR);
        if reg_cr == 0 || reg_cr == 0xea {
            return Ok(());
        }
        if !self.btcoex {
            self.write16_clr(REG_GPIO_MUXCFG, BIT_EN_SIC);
        }
        self.write32(REG_HISR0, 0xffff_ffff);
        self.write32(REG_HISR1, 0xffff_ffff);
        self.write32(REG_HIMR0, 0);
        self.write32(REG_HIMR1, 0);
        let ori_fsmc0 = self.read16(REG_APS_FSMCO);
        self.write16(REG_APS_FSMCO, ori_fsmc0 & !(APS_FSMCO_HW_POWERDOWN as u16));
        self.write8_clr(REG_TX_RPT_CTRL, 1 << 1);
        self.write8(REG_CR, 0);
        mac::pwr_seq_parser(&self.usb, self.cut, &crate::tables::ENTER_LPS_FLOW_8821A)?;
        if self.read8(REG_MCUFW_CTRL) as u32 & BIT_RAM_DL_SEL != 0 {
            self.reset_8051();
        }
        self.write8_clr(REG_SYS_FUNC_EN + 1, 1 << 2);
        self.write8(REG_MCUFW_CTRL, 0);
        mac::pwr_seq_parser(&self.usb, self.cut, &crate::tables::CARD_DISABLE_FLOW_8821A)?;
        if ori_fsmc0 as u32 & APS_FSMCO_HW_POWERDOWN != 0 {
            self.write16_set(REG_APS_FSMCO, APS_FSMCO_HW_POWERDOWN);
        }
        Ok(())
    }

    /// rtw_fw_send_h2c_command
    pub fn send_h2c(&mut self, h2c: [u8; 8]) -> Result<()> {
        let mut b = self.h2c_box;
        let r = crate::fw::send_h2c(&self.usb, &mut b, h2c);
        self.h2c_box = b;
        // a firmware that stops draining its H2C mailboxes has hung
        let c = &self.usb.health.h2c_consecutive;
        if r.is_ok() { c.store(0, std::sync::atomic::Ordering::Relaxed) } else { c.fetch_add(1, std::sync::atomic::Ordering::Relaxed); }
        r
    }

    /// First reserved page (beacon queue head): TX FIFO pages minus the driver's reserved pages.
    pub fn rsvd_boundary(&self) -> u32 {
        TXFF_SIZE / PAGE_SIZE - RSVD_DRV_PG_NUM
    }

    pub fn rqpn(&self) -> Rqpn {
        RQPN_TABLE_8821A[self.bulkout_num as usize]
    }

    /// rtw88xxa_power_on, with rtw_core_start's RCR write appended.
    pub fn power_on(&mut self, fw: &[u8]) -> Result<()> {
        self.h2c_box = 0;
        self.btcoex = self.read32_mask(REG_WL_BT_PWR_CTRL, BIT_BT_FUNC_EN) != 0;

        self.hw_reset();
        self.init_power_on()?;

        // rtw_set_trx_fifo_info (8051: rsvd_pg_num = rsvd_drv_pg_num)
        let txff_pg_num = TXFF_SIZE / PAGE_SIZE;
        let rsvd_boundary = txff_pg_num - RSVD_DRV_PG_NUM;
        let acq_pg_num = rsvd_boundary;

        mac::llt_init(&self.usb, rsvd_boundary)?;
        self.write32_set(REG_TXDMA_OFFSET_CHK, BIT_DROP_DATA_EN);

        crate::fw::download(&self.usb, fw)?;

        self.write8(REG_HMETFR, 0xf);
        self.load_table(&RTW8821A_MAC, TableKind::Mac);

        // rtw88xxau_init_queue_reserved_page
        let pg = PAGE_TABLE_8821A[self.bulkout_num as usize];
        let (hq, nq, lq, exq, gapq) = (pg[0], pg[1], pg[2], pg[3], pg[4]);
        let pubq = acq_pg_num - hq - lq - nq - exq - gapq;
        self.write32(REG_RQPN_NPQ, (nq & 0xff) | ((exq & 0xff) << 16));
        self.write32(REG_RQPN, BIT_LD_RQPN | (hq & 0xff) | ((lq & 0xff) << 8) | ((pubq & 0xff) << 16));

        // rtw88xxau_init_tx_buffer_boundary
        let b = rsvd_boundary as u8;
        self.write8(REG_BCNQ_BDNY, b);
        self.write8(REG_MGQ_BDNY, b);
        self.write8(REG_WMAC_LBK_BF_HD, b);
        self.write8(REG_TRXFF_BNDY, b);
        self.write8(REG_DWBCN0_CTRL + 1, b);

        // rtw88xxau_init_queue_priority
        let r = self.rqpn();
        let mut pq = self.read16(REG_TXDMA_PQ_MAP) & 0x7;
        pq |= ((r.hi as u16) & 3) << 14;
        pq |= ((r.mg as u16) & 3) << 12;
        pq |= ((r.bk as u16) & 3) << 10;
        pq |= ((r.be as u16) & 3) << 8;
        pq |= ((r.vi as u16) & 3) << 6;
        pq |= ((r.vo as u16) & 3) << 4;
        self.write16(REG_TXDMA_PQ_MAP, pq);
        if self.bulkout_num == 4 {
            self.write8(REG_HIQ_NO_LMT_EN, 0xff);
        }

        self.write16(REG_TRXFF_BNDY + 2, (RXFF_SIZE - REPORT_BUF - 1) as u16);
        self.write8(REG_RX_DRVINFO_SZ, PHY_STATUS_SIZE as u8);
        self.write32(REG_HIMR0, 0);
        self.write32(REG_HIMR1, 0);
        self.write32_mask(REG_CR, 0x30000, 0x2);

        // rtw88xxa_init_wmac_setting
        self.write16(REG_RXFLTMAP0, 0xffff);
        // 0x0400 = PS-Poll (rtw88); also pass BlockAckReq (subtype 8) up for the station's reorder buffer
        self.write16(REG_RXFLTMAP1, 0x0500);
        self.write16(REG_RXFLTMAP2, 0xffff);
        self.write32(REG_MAR, 0xffff_ffff);
        self.write32(REG_MAR + 4, 0xffff_ffff);

        // rtw88xxa_init_adaptive_ctrl
        self.write32_mask(REG_RRSR, 0xfffff, 0xffff1);
        self.write16(REG_RETRY_LIMIT, 0x3030);

        // rtw88xxa_init_edca
        self.write16(REG_SPEC_SIFS, 0x100a);
        self.write16(REG_MAC_SPEC_SIFS, 0x100a);
        self.write16(REG_SIFS, 0x100a);
        self.write16(REG_SIFS + 2, 0x100a);
        self.write32(REG_EDCA_BE_PARAM, 0x005E_A42B);
        self.write32(REG_EDCA_BK_PARAM, 0x0000_A44F);
        self.write32(REG_EDCA_VI_PARAM, 0x005E_A324);
        self.write32(REG_EDCA_VO_PARAM, 0x002F_A226);
        self.write8(REG_USTIME_TSF, 0x50);
        self.write8(REG_USTIME_EDCA, 0x50);

        self.write8_set(REG_FWHW_TXQ_CTRL, 1 << 7);
        self.write8(REG_ACKTO, 0x80);

        // rtw88xxau_tx_aggregation
        self.write32_mask(REG_DWBCN0_CTRL, 0xf0, USB_TX_AGG_DESC_NUM);
        self.write8(REG_DWBCN1_CTRL, (USB_TX_AGG_DESC_NUM << 1) as u8);

        // rtw88xxa_init_beacon_parameters
        let mut v16 = ((BIT_DIS_TSF_UDT << 8) | BIT_DIS_TSF_UDT) as u16;
        if self.btcoex {
            v16 |= BIT_EN_BCN_FUNCTION as u16;
        }
        self.write16(REG_BCN_CTRL, v16);
        let tbtt_time = 0x04 | (0x064 << BIT_SHIFT_TBTT_HOLD_TIME_AP);
        self.write32_mask(REG_TBTT_PROHIBIT, 0xfffff, tbtt_time);
        self.write8(REG_DRVERLYINT, 0x05);
        self.write8(REG_BCNDMATIM, 0x02);
        self.write16(REG_BCNTCFG, 0x4413);
        self.write8(REG_BCN_MAX_ERR, 0xff);

        // rtw_usb_interface_cfg -> rtw_usb_init_burst_pkt_len
        let burst = if self.high_speed { BIT_DMA_BURST_SIZE_512 } else { BIT_DMA_BURST_SIZE_64 };
        let rxdma = BIT_DMA_BURST_CNT | BIT_DMA_MODE | ((burst << 4) & BIT_DMA_BURST_SIZE);
        self.write8(REG_RXDMA_MODE, rxdma as u8);
        self.write16_set(REG_TXDMA_OFFSET_CHK, BIT_DROP_DATA_EN);

        self.write8(REG_USB3_RXITV, 0x01);
        self.write16(REG_RXDMA_STATUS, 0x7400);
        self.write8(REG_RXDMA_STATUS + 1, 0xf5);
        self.write8(REG_AMPDU_MAX_TIME, 0x5e);
        self.write32(REG_AMPDU_MAX_LENGTH, 0xffff_ffff);
        self.write8(REG_USTIME_TSF, 0x50);
        self.write8(REG_USTIME_EDCA, 0x50);
        self.write8_set(REG_SINGLE_AMPDU_CTRL, BIT_EN_SINGLE_APMDU);
        self.write8(REG_RX_PKT_LIMIT, 0x18);
        self.write8(REG_PIFS, 0x00);
        self.write16(REG_MAX_AGGR_NUM, 0x1f1f);
        self.write8(REG_FWHW_TXQ_CTRL, 0x80);
        self.write32(REG_FAST_EDCA_CTRL, 0x0308_7777);
        self.write8_set(REG_RSV_CTRL, (1 << 5) | (1 << 6));

        self.write32(REG_ARFR0, 0x0000_0010);
        self.write32(REG_ARFRH0, 0xffff_f000);
        self.write32(REG_ARFR1_V1, 0x0000_0010);
        self.write32(REG_ARFRH1_V1, 0x003f_f000);
        self.write32(REG_ARFR2_V1, 0x0000_0015);
        self.write32(REG_ARFRH2_V1, 0x003f_f000);
        self.write32(REG_ARFR3_V1, 0x0000_0015);
        self.write32(REG_ARFRH3_V1, 0xffcf_f000);

        self.write8_set(REG_CR, BIT_MACTXEN | BIT_MACRXEN);

        self.phy_bb_config();
        self.phy_rf_config();

        self.switch_band(Band::G2);

        self.write32(0x670 /* RTW_SEC_CMD_REG */, (1 << 31) | (1 << 30));
        self.write8(REG_HWSEQ_CTRL, 0xff);
        self.write32(REG_BAR_MODE_CTRL, 0x0201_ffff);
        self.write8(REG_NAV_CTRL + 2, 0);
        self.write8_clr(REG_GPIO_MUXCFG, 1 << 5);

        // rtw_phy_init + rtw88xxa_pwrtrack_init
        self.dm_init();
        self.pwrtrack_init();

        self.write8_clr(REG_QUEUE_CTRL, 1 << 3);
        self.write8(REG_FWHW_TXQ_CTRL + 1, 0x0f);
        self.write8(REG_EARLY_MODE_CONTROL + 3, 0x01);
        self.write16(REG_TX_RPT_TIME, 0x3df0);
        self.write8(REG_SYS_SDIO_CTRL, 0x0);
        self.write8(REG_ACLK_MON, 0x0);
        self.write8(REG_USB_HRPWM, 0);
        self.write32_set(REG_FWHW_TXQ_CTRL, 1 << 12);

        if self.btcoex {
            // TODO: rtw_coex_power_on_setting / rtw_coex_init_hw_config
            eprintln!("rtw-usb: BT function enabled on chip; BT coexistence setup not ported");
        }

        // rtw_core_start: rcr reset after powered on
        self.write32(REG_RCR, self.rcr);

        // rtw_usb_dynamic_rx_agg_v2(enable=true) on high speed
        self.set_rx_agg(true);

        if self.usb.error_count() > 0 {
            return Err(Error::Usb(format!("{} register accesses failed during init", self.usb.error_count())));
        }
        mdelay(1);
        Ok(())
    }

    /// rtw_usb_dynamic_rx_agg_v2
    pub fn set_rx_agg(&self, enable: bool) {
        let (size, timeout) = if enable { (0x5u16, 0x20u16) } else { (0, 1) };
        self.write16(REG_RXDMA_AGG_PG_TH, size | (timeout << 8));
        self.write8_set(REG_TXDMA_PQ_MAP, BIT_RXDMA_AGG_EN);
    }
}
