//! RF calibration / TX power check: init, then for ch 36 and 157 at 20/40/80 MHz
//! print the per-rate TX power index (efuse base, by-rate offset, FCC limit,
//! final index) and run IQK, printing its result and duration.
//! cargo run --release -p rtw-usb --example rf
use std::time::{Duration, Instant};

use rtw_usb::{Bandwidth, Device};

fn main() {
    let fw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../firmware/rtw8821a_fw.bin")).unwrap();
    let mut dev = Device::open().unwrap();
    let t = Instant::now();
    dev.init(&fw).unwrap();
    println!("init {:?}", t.elapsed());
    let s = dev.rf_status();
    println!(
        "btcoex: BT_FUNC_EN {} | efuse board option {:#04x} (btcoex board {}) bt_setting {:#04x} (share_ant {})",
        s.btcoex, s.rf_board_option, s.btcoex_board, s.bt_setting, s.bt_setting & 1 != 0
    );
    // 2.4 GHz 40 MHz with an explicit secondary offset: ch 1 HT40+ (center 3), ch 11 HT40- (center 9)
    for (ch, center) in [(1u8, 3u8), (11, 9)] {
        dev.set_channel_opts(ch, Bandwidth::Bw40, rtw_usb::ChanOpts { center: Some(center), scan: false }).unwrap();
        let t = Instant::now();
        dev.prepare_tx();
        let s = dev.rf_status();
        println!("ch {ch} HT40 center {center}: IQK took {:?}: {}", t.elapsed(), s.iqk.unwrap_or_default());
        let line: Vec<String> = s.tx_power.iter().map(|(r, b, o, l, i)| format!("{r:?}={i}({b}{o:+}|{l})")).collect();
        println!("  txpwr idx(base offset|limit): {}", line.join(" "));
    }
    for ch in [1u8, 36, 157] {
        for bw in [Bandwidth::Bw20, Bandwidth::Bw40, Bandwidth::Bw80] {
            if ch <= 14 && bw != Bandwidth::Bw20 {
                continue;
            }
            dev.set_channel_bw(ch, bw).unwrap();
            let t = Instant::now();
            dev.prepare_tx();
            let iqk_t = t.elapsed();
            let s = dev.rf_status();
            println!("ch {ch} {bw:?}: IQK took {iqk_t:?}: {}", s.iqk.unwrap_or_default());
            let line: Vec<String> = s.tx_power.iter().map(|(r, b, o, l, i)| format!("{r:?}={i}({b}{o:+}|{l})")).collect();
            println!("  txpwr idx(base offset|limit): {}", line.join(" "));
        }
    }
    // let the watchdog run DIG / power tracking a few rounds on ch 157
    dev.set_channel_bw(157, Bandwidth::Bw80).unwrap();
    for _ in 0..4 {
        std::thread::sleep(Duration::from_millis(2100));
        let s = dev.rf_status();
        println!(
            "thermal {} avg {} efuse {} delta_pwr {} | igi {:#x} fa ofdm {} cck {} cca {} ok {} err {}",
            s.thermal, s.thermal_avg, s.thermal_efuse, s.delta_power_index, s.igi, s.fa_ofdm, s.fa_cck, s.cca, s.ofdm_ok, s.ofdm_err
        );
    }
}
