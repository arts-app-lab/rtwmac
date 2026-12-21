//! AP-mode beacon smoke test: open network `ssid` on `channel`, hardware (`hw`)
//! or software (`sw`) beacons, for `secs` seconds. Counts probe requests seen.
//! cargo run -p rtw-usb --example beacon -- <hw|sw> <channel> <ssid> [secs]
use std::time::{Duration, Instant};

use rtw_usb::{Device, Rate, TxOpts};

fn beacon(me: [u8; 6], ssid: &[u8], ch: u8, seq: u16, tsf: u64) -> Vec<u8> {
    let mut f = vec![0x80, 0, 0, 0];
    f.extend([0xff; 6]);
    f.extend(me);
    f.extend(me);
    f.extend(((seq & 0xfff) << 4).to_le_bytes());
    f.extend(tsf.to_le_bytes());
    f.extend(100u16.to_le_bytes());
    f.extend(0x0401u16.to_le_bytes()); // ESS, short slot
    f.extend([0, ssid.len() as u8]);
    f.extend(ssid);
    if ch > 14 {
        f.extend([1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]);
    } else {
        f.extend([1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
    }
    f.extend([3, 1, ch]);
    f.extend([5, 4, 0, 1, 0, 0]); // TIM
    f
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let hw = a.get(1).map(|s| s == "hw").unwrap_or(true);
    let ch: u8 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(36);
    let ssid = a.get(3).cloned().unwrap_or("rtwmac-bcn".into());
    let secs: u64 = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(30);
    let fw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../firmware/rtw8821a_fw.bin")).unwrap();
    let mut dev = Device::open().unwrap();
    dev.init(&fw).unwrap();
    dev.set_channel(ch).unwrap();
    dev.start_ap(100).unwrap();
    let me = dev.mac_addr();
    eprintln!("AP {} ch {ch} {} beacons, tsf {}", ssid, if hw { "hardware" } else { "software" }, dev.tsf());
    if hw {
        dev.set_beacon(Some(&beacon(me, ssid.as_bytes(), ch, 0, 0))).unwrap();
        eprintln!("beacon downloaded");
    }
    let start = Instant::now();
    let mut next = Instant::now();
    let mut seq = 0u16;
    let (mut probes, mut frames) = (0u32, 0u32);
    while start.elapsed() < Duration::from_secs(secs) {
        if !hw && Instant::now() >= next {
            let b = beacon(me, ssid.as_bytes(), ch, seq, dev.tsf());
            seq = seq.wrapping_add(1);
            dev.send(&b, TxOpts { rate: Rate::lowest_for_channel(ch), no_ack: true, ..Default::default() }).unwrap();
            next += Duration::from_micros(102_400);
        }
        if let Some(f) = dev.recv(Duration::from_millis(5)).unwrap() {
            frames += 1;
            if f.data.len() > 24 && f.data[0] == 0x40 {
                probes += 1;
            }
        }
    }
    let s = dev.stats();
    eprintln!("done: rx {frames} probe-req {probes} tx {} tx_err {} tsf {}", s.tx_frames, s.tx_errors, dev.tsf());
    dev.stop_ap().unwrap();
}
