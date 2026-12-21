#!/usr/bin/env python3
"""Mechanically convert Linux rtw88 rtw8821a_table.c into Rust (src/tables.rs).

usage: gen_tables.py <vendor/rtw88/rtw8821a_table.c> > src/tables.rs
"""
import re, sys

text = open(sys.argv[1]).read()
text = re.sub(r"/\*.*?\*/", " ", text, flags=re.S)
text = re.sub(r"//[^\n]*", " ", text)

K = {
    "RTW_PWR_CMD_READ": 0, "RTW_PWR_CMD_WRITE": 1, "RTW_PWR_CMD_POLLING": 2,
    "RTW_PWR_CMD_DELAY": 3, "RTW_PWR_CMD_END": 4,
    "RTW_PWR_ADDR_MAC": 0, "RTW_PWR_ADDR_USB": 1, "RTW_PWR_ADDR_PCIE": 2, "RTW_PWR_ADDR_SDIO": 3,
    "RTW_PWR_INTF_SDIO_MSK": 1, "RTW_PWR_INTF_USB_MSK": 2, "RTW_PWR_INTF_PCI_MSK": 4,
    "RTW_PWR_INTF_ALL_MSK": 0xf,
    "RTW_PWR_CUT_TEST_MSK": 1, "RTW_PWR_CUT_A_MSK": 2, "RTW_PWR_CUT_B_MSK": 4,
    "RTW_PWR_CUT_C_MSK": 8, "RTW_PWR_CUT_D_MSK": 16, "RTW_PWR_CUT_E_MSK": 32,
    "RTW_PWR_CUT_F_MSK": 64, "RTW_PWR_CUT_G_MSK": 128, "RTW_PWR_CUT_ALL_MSK": 0xff,
    "RTW_PWR_DELAY_US": 0, "RTW_PWR_DELAY_MS": 1,
    "BIT": lambda n: 1 << n,
}

def ev(e):
    e = e.strip()
    e = re.sub(r"\b(0x[0-9A-Fa-f]+|\d+)[uU]?\b", r"\1", e)
    return eval(e, {"__builtins__": {}}, K)

def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch in "({":
            depth += 1
        elif ch in ")}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur); cur = ""
        else:
            cur += ch
    if cur.strip():
        out.append(cur)
    return [x.strip() for x in out if x.strip()]

def hexs(v): return f"0x{v:08x}"

print("// SPDX-License-Identifier: BSD-3-Clause")
print("// Copyright(c) 2024  Realtek Corporation")
print("//")
print("// RTL8821A register tables, mechanically converted from Linux rtw88")
print("// rtw8821a_table.c by tools/gen_tables.py. Do not edit by hand.")
print("#![allow(dead_code)]")
print()
print("use crate::tables_types::*;")
print()

seq_names = {}
for m in re.finditer(r"(static\s+)?const\s+(u32|u8|struct\s+\w+)\s*(\*\s*const\s+)?(\w+)\s*(\[[^\]]*\])+\s*=\s*\{(.*?)\};", text, re.S):
    ctype, ptr, name, body = m.group(2), m.group(3), m.group(4), m.group(6)
    rname = name.upper()
    if ctype == "u32":
        vals = [ev(x) for x in split_top(body)]
        print(f"pub static {rname}: [u32; {len(vals)}] = [")
        for i in range(0, len(vals), 2):
            print("    " + ", ".join(hexs(v) for v in vals[i:i + 2]) + ",")
        print("];\n")
    elif ctype == "u8":
        rows = split_top(body)
        if rows and rows[0].startswith("{"):
            rows = [[ev(x) for x in split_top(r.strip()[1:-1])] for r in rows]
            n = len(rows[0])
            print(f"pub static {rname}: [[u8; {n}]; {len(rows)}] = [")
            for r in rows:
                print("    [" + ", ".join(str(v) for v in r) + "],")
            print("];\n")
        else:
            vals = [ev(x) for x in rows]
            print(f"pub static {rname}: [u8; {len(vals)}] = [" + ", ".join(str(v) for v in vals) + "];\n")
    elif "rtw_phy_pg_cfg_pair" in ctype:
        rows = [[ev(x) for x in split_top(r.strip()[1:-1])] for r in split_top(body)]
        print(f"pub static {rname}: [PhyPgCfgPair; {len(rows)}] = [")
        for r in rows:
            print(f"    PhyPgCfgPair {{ band: {r[0]}, rf_path: {r[1]}, tx_num: {r[2]}, addr: {hexs(r[3])}, bitmask: {hexs(r[4])}, data: {hexs(r[5])} }},")
        print("];\n")
    elif "rtw_txpwr_lmt_cfg_pair" in ctype:
        rows = [[ev(x) for x in split_top(r.strip()[1:-1])] for r in split_top(body)]
        print(f"pub static {rname}: [TxpwrLmtCfgPair; {len(rows)}] = [")
        for r in rows:
            print(f"    TxpwrLmtCfgPair {{ regd: {r[0]}, band: {r[1]}, bw: {r[2]}, rs: {r[3]}, ch: {r[4]}, lmt: {r[5]} }},")
        print("];\n")
    elif "rtw_pwr_seq_cmd" in ctype and ptr:
        items = [x for x in split_top(body) if x != "NULL"]
        print(f"pub static {rname}: [&[PwrSeqCmd]; {len(items)}] = [" + ", ".join("&" + x.upper() for x in items) + "];\n")
    elif "rtw_pwr_seq_cmd" in ctype:
        rows = [[ev(x) for x in split_top(r.strip()[1:-1])] for r in split_top(body)]
        print(f"pub static {rname}: [PwrSeqCmd; {len(rows)}] = [")
        for r in rows:
            print(f"    PwrSeqCmd {{ offset: 0x{r[0]:04x}, cut_mask: 0x{r[1]:02x}, intf_mask: 0x{r[2]:02x}, base: {r[3]}, cmd: {r[4]}, mask: 0x{r[5]:02x}, value: 0x{r[6]:02x} }},")
        print("];\n")
    else:
        sys.stderr.write(f"skipping {name} ({ctype})\n")
