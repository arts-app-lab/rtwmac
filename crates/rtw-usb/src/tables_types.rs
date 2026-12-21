// SPDX-License-Identifier: BSD-3-Clause
// Copyright(c) 2018-2019  Realtek Corporation
//
// Table entry types (port of struct definitions in rtw88 main.h / phy.h).

#[derive(Clone, Copy, Debug)]
pub struct PhyPgCfgPair {
    pub band: u32,
    pub rf_path: u32,
    pub tx_num: u32,
    pub addr: u32,
    pub bitmask: u32,
    pub data: u32,
}

#[derive(Clone, Copy, Debug)]
pub struct TxpwrLmtCfgPair {
    pub regd: u8,
    pub band: u8,
    pub bw: u8,
    pub rs: u8,
    pub ch: u8,
    pub lmt: i8,
}

#[derive(Clone, Copy, Debug)]
pub struct PwrSeqCmd {
    pub offset: u16,
    pub cut_mask: u8,
    pub intf_mask: u8,
    pub base: u8,
    pub cmd: u8,
    pub mask: u8,
    pub value: u8,
}

pub const PWR_CMD_READ: u8 = 0;
pub const PWR_CMD_WRITE: u8 = 1;
pub const PWR_CMD_POLLING: u8 = 2;
pub const PWR_CMD_DELAY: u8 = 3;
pub const PWR_CMD_END: u8 = 4;
pub const PWR_ADDR_SDIO: u8 = 3;
pub const PWR_INTF_USB_MSK: u8 = 1 << 1;
pub const PWR_DELAY_US: u8 = 0;
