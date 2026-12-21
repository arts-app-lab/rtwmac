//! Check set_bssid filtering: count frames per transmitter with and without a BSSID filter.
//! cargo run -p rtw-usb --example bssid -- <channel> <bssid>
use std::collections::BTreeMap;
use std::time::{Duration, Instant};
use rtw_usb::{Device, Rate, TxOpts};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let ch: u8 = a.get(1).and_then(|s| s.parse().ok()).unwrap_or(6);
    let b: Vec<u8> = a.get(2).map(|s| s.split(':').map(|x| u8::from_str_radix(x, 16).unwrap()).collect()).unwrap_or(vec![0x02, 0x00, 0x00, 0x00, 0x2a, 0x58]);
    let bssid: [u8; 6] = b.try_into().unwrap();
    let fw = std::fs::read(concat!(env!("CARGO_MANIFEST_DIR"), "/../../firmware/rtw8821a_fw.bin")).unwrap();
    let mut dev = Device::open().unwrap();
    dev.init(&fw).unwrap();
    dev.set_channel(ch).unwrap();
    let me = dev.mac_addr();
    for filt in [None, Some(bssid), None] {
        dev.set_bssid(filt).unwrap();
        while dev.recv(Duration::ZERO).unwrap().is_some() {}
        // unicast probe request to the AP to look at ACK/retry behaviour
        let mut f = vec![0x40, 0, 0, 0];
        f.extend_from_slice(&bssid); f.extend_from_slice(&me); f.extend_from_slice(&bssid);
        f.extend_from_slice(&[0x10, 0, 0, 0]);
        dev.send(&f, TxOpts { rate: Rate::lowest_for_channel(ch), no_ack: false, retries: 0, ..Default::default() }).unwrap();
        let mut per: BTreeMap<String, (u32, u32)> = BTreeMap::new();
        let end = Instant::now() + Duration::from_millis(1500);
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            let Some(fr) = dev.recv(left).unwrap() else { break };
            if fr.data.len() < 16 { continue; }
            let fc = u16::from_le_bytes([fr.data[0], fr.data[1]]);
            let key = format!("type{} sub{:2} ta {}", (fc >> 2) & 3, (fc >> 4) & 0xf,
                fr.data[10..16].iter().map(|x| format!("{x:02x}")).collect::<Vec<_>>().join(":"));
            let e = per.entry(key).or_default();
            e.0 += 1;
            if fc & 0x0800 != 0 { e.1 += 1; }
        }
        println!("filter {:?}:", filt.map(|_| "bssid"));
        for (k, (n, r)) in per { println!("  {k}  n={n} retries={r}"); }
    }
}
