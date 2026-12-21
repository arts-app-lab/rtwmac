//! Hardware smoke test: open the adapter, bring it up, hop channels and print
//! BSSes seen in beacons / probe responses.
//!
//! cargo run -p rtw-usb --example scan -- [--probe] [--dwell MS] [--channels 1,6,11,36]

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use rtw_usb::{Device, Rate, TxOpts};

fn parse_bss(f: &[u8]) -> Option<([u8; 6], String, Option<u8>, bool)> {
    if f.len() < 36 {
        return None;
    }
    let fc = u16::from_le_bytes([f[0], f[1]]);
    let (ftype, sub) = ((fc >> 2) & 3, (fc >> 4) & 0xf);
    if ftype != 0 || !(sub == 8 || sub == 5) {
        return None;
    }
    let mut bssid = [0u8; 6];
    bssid.copy_from_slice(&f[16..22]);
    let mut ssid = String::new();
    let mut ds = None;
    let mut ies = &f[36..];
    while ies.len() >= 2 {
        let (id, len) = (ies[0], ies[1] as usize);
        if ies.len() < 2 + len {
            break;
        }
        let body = &ies[2..2 + len];
        match id {
            0 => ssid = String::from_utf8_lossy(body).into_owned(),
            3 if len == 1 => ds = Some(body[0]),
            _ => {}
        }
        ies = &ies[2 + len..];
    }
    Some((bssid, ssid, ds, sub == 5))
}

fn probe_request(sa: [u8; 6], seq: u16, ch: u8) -> Vec<u8> {
    let mut f = vec![0x40, 0x00, 0x00, 0x00];
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&sa);
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&((seq & 0xfff) << 4).to_le_bytes());
    f.extend_from_slice(&[0, 0]); // wildcard SSID
    if ch <= 14 {
        f.extend_from_slice(&[1, 8, 0x82, 0x84, 0x8b, 0x96, 0x0c, 0x12, 0x18, 0x24]);
        f.extend_from_slice(&[50, 4, 0x30, 0x48, 0x60, 0x6c]);
    } else {
        f.extend_from_slice(&[1, 8, 0x8c, 0x12, 0x98, 0x24, 0xb0, 0x48, 0x60, 0x6c]);
    }
    f.extend_from_slice(&[3, 1, ch]);
    f
}

fn mac_str(m: &[u8; 6]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let probe = args.iter().any(|a| a == "--probe");
    let dwell = args
        .iter()
        .position(|a| a == "--dwell")
        .and_then(|i| args.get(i + 1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(400u64);
    let channels: Vec<u8> = args
        .iter()
        .position(|a| a == "--channels")
        .and_then(|i| args.get(i + 1))
        .map(|s| s.split(',').filter_map(|c| c.parse().ok()).collect())
        .unwrap_or_else(|| {
            vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 36, 40, 44, 48, 149, 153, 157, 161, 165]
        });
    let fw_path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../firmware/rtw8821a_fw.bin");
    let fw = std::fs::read(fw_path).expect("read firmware");

    let t = Instant::now();
    let mut dev = Device::open().expect("open");
    println!("opened in {:?}, efuse MAC {}", t.elapsed(), mac_str(&dev.mac_addr()));
    let t = Instant::now();
    dev.init(&fw).expect("init");
    println!("init done in {:?}, firmware {}", t.elapsed(), dev.fw_version().unwrap());

    let me = dev.mac_addr();
    // bssid -> (ssid, channel, rssi, beacons, probe_resps)
    let mut seen: BTreeMap<[u8; 6], (String, u8, i8, u32, u32)> = BTreeMap::new();
    let mut seq = 0u16;
    let mut total = 0u64;
    let mut bad_fcs = 0u64;
    for &ch in &channels {
        let t = Instant::now();
        dev.set_channel(ch).expect("set_channel");
        let tune = t.elapsed();
        while dev.recv(Duration::from_millis(0)).unwrap().is_some() {}
        if probe {
            seq = seq.wrapping_add(1);
            let opts = TxOpts { rate: Rate::lowest_for_channel(ch), no_ack: true, retries: 0, ..Default::default() };
            dev.send(&probe_request(me, seq, ch), opts).expect("send");
        }
        let end = Instant::now() + Duration::from_millis(dwell);
        let mut n = 0;
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let Some(f) = dev.recv(left).unwrap() else { break };
            total += 1;
            n += 1;
            if !f.fcs_ok {
                bad_fcs += 1;
                continue;
            }
            if let Some((bssid, ssid, ds, is_resp)) = parse_bss(&f.data) {
                if is_resp && f.data[4..10] == me {
                    println!("  probe response for us from {} \"{}\" ch {} {} dBm", mac_str(&bssid), ssid, ds.unwrap_or(f.channel), f.rssi_dbm);
                }
                let e = seen.entry(bssid).or_insert((ssid.clone(), ds.unwrap_or(f.channel), f.rssi_dbm, 0, 0));
                if !ssid.is_empty() {
                    e.0 = ssid;
                }
                e.1 = ds.unwrap_or(f.channel);
                e.2 = f.rssi_dbm;
                if is_resp {
                    e.4 += 1;
                } else {
                    e.3 += 1;
                }
            }
        }
        println!("ch {ch:3}: tuned in {tune:?}, {n} frames");
    }
    println!("\n{total} frames total, {bad_fcs} with bad FCS\n");
    println!("{:<17}  {:>3}  {:>5}  {:>4} {:>4}  SSID", "BSSID", "CH", "RSSI", "BCN", "PRSP");
    for (b, (ssid, ch, rssi, bc, pr)) in &seen {
        println!("{}  {:>3}  {:>5}  {:>4} {:>4}  {}", mac_str(b), ch, rssi, bc, pr, ssid);
    }
}
