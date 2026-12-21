//! Sniff one AP at a given width: beacons + data frames' rate / RX bandwidth.
//! cargo run -p rtw-usb --example bw -- <primary> <20|40|80> <bssid> [secs]
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use rtw_usb::{Bandwidth, Device};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let ch: u8 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(157);
    let bw = match a.get(2).map(|s| s.as_str()) {
        Some("20") => Bandwidth::Bw20,
        Some("40") => Bandwidth::Bw40,
        _ => Bandwidth::Bw80,
    };
    let b: Vec<u8> = a.get(3).map(|s| s.split(':').map(|x| u8::from_str_radix(x, 16).unwrap()).collect())
        .unwrap_or(vec![0x02, 0x00, 0x00, 0x00, 0x54, 0x0f]);
    let bssid: [u8; 6] = b.try_into().unwrap();
    let secs: u64 = a.get(4).and_then(|s| s.parse().ok()).unwrap_or(5);
    let fw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../firmware/rtw8821a_fw.bin")).unwrap();
    let mut dev = Device::open().unwrap();
    dev.init(&fw).unwrap();
    dev.set_channel_bw(ch, bw).unwrap();
    dev.set_promiscuous(true);
    println!("tuned ch {ch} @ {} MHz", bw.mhz());
    let mut beacons = 0u32;
    let mut bcn_rssi = 0i32;
    let mut per: BTreeMap<String, u32> = BTreeMap::new();
    let end = Instant::now() + Duration::from_secs(secs);
    while let Some(left) = end.checked_duration_since(Instant::now()) {
        let Some(f) = dev.recv(left).unwrap() else { break };
        if !f.fcs_ok || f.data.len() < 16 { continue; }
        let fc = u16::from_le_bytes([f.data[0], f.data[1]]);
        let (ty, sub) = ((fc >> 2) & 3, (fc >> 4) & 0xf);
        let ta = &f.data[10..16];
        if ty == 0 && sub == 8 && ta == bssid {
            beacons += 1;
            bcn_rssi += f.rssi_dbm as i32;
        }
        if ty == 2 && (ta == bssid || f.data[4..10] == bssid) {
            let dir = if ta == bssid { "from-AP" } else { "to-AP" };
            *per.entry(format!("{dir} {:?} {}MHz", f.rate, f.bw.mhz())).or_default() += 1;
        }
    }
    println!("beacons from AP: {beacons} (avg {} dBm)", if beacons > 0 { bcn_rssi / beacons as i32 } else { 0 });
    for (k, n) in per { println!("  data {k}: {n}"); }
    println!("stats: {:?}", dev.stats());
}
