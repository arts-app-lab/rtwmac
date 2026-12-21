//! Tiny ARP + ICMP-echo responder shared by the examples: pretends to be a host on the
//! wire behind the feth peer.

pub fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    for c in data.chunks(2) {
        let w = if c.len() == 2 { u16::from_be_bytes([c[0], c[1]]) } else { u16::from_be_bytes([c[0], 0]) };
        sum += w as u32;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Builds a reply into `out`; returns its length, or None if the frame is not for us.
pub fn respond(frame: &[u8], me_mac: [u8; 6], me_ip: [u8; 4], out: &mut [u8]) -> Option<(usize, &'static str)> {
    if frame.len() < 14 {
        return None;
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    match ethertype {
        0x0806 if frame.len() >= 42 => {
            let a = &frame[14..42];
            // Ethernet/IPv4 ARP request for our address.
            if a[0..8] != [0, 1, 8, 0, 6, 4, 0, 1] || a[24..28] != me_ip {
                return None;
            }
            let r = &mut out[..42];
            r[0..6].copy_from_slice(&a[8..14]);
            r[6..12].copy_from_slice(&me_mac);
            r[12..14].copy_from_slice(&[0x08, 0x06]);
            r[14..22].copy_from_slice(&[0, 1, 8, 0, 6, 4, 0, 2]);
            r[22..28].copy_from_slice(&me_mac);
            r[28..32].copy_from_slice(&me_ip);
            r[32..42].copy_from_slice(&a[8..18]); // requester's sha + spa
            Some((42, "ARP reply"))
        }
        0x0800 if frame.len() >= 34 => {
            let ip = &frame[14..];
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
            let frag = u16::from_be_bytes([ip[6], ip[7]]) & 0x3fff;
            if ip[0] >> 4 != 4 || ihl < 20 || total < ihl + 8 || total > ip.len() || frag != 0 {
                return None;
            }
            if ip[9] != 1 || ip[16..20] != me_ip || ip[ihl] != 8 {
                return None;
            }
            let len = 14 + total;
            if len > out.len() {
                return None;
            }
            out[..len].copy_from_slice(&frame[..len]);
            out.copy_within(6..12, 0);
            out[6..12].copy_from_slice(&me_mac);
            let rip = &mut out[14..len];
            let (src, dst): ([u8; 4], [u8; 4]) = (rip[12..16].try_into().unwrap(), rip[16..20].try_into().unwrap());
            rip[12..16].copy_from_slice(&dst);
            rip[16..20].copy_from_slice(&src);
            rip[8] = 64;
            rip[10..12].fill(0);
            let c = checksum(&rip[..ihl]);
            rip[10..12].copy_from_slice(&c.to_be_bytes());
            let icmp = &mut rip[ihl..total];
            icmp[0] = 0; // echo reply
            icmp[2..4].fill(0);
            let c = checksum(icmp);
            icmp[2..4].copy_from_slice(&c.to_be_bytes());
            Some((len, "ICMP echo reply"))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: [u8; 6] = [2, 0, 0, 0, 0, 2];
    const IP: [u8; 4] = [10, 99, 0, 2];

    #[test]
    fn arp_reply() {
        let mut f = vec![0xff; 6];
        f.extend([2, 0, 0, 0, 0, 1, 8, 6, 0, 1, 8, 0, 6, 4, 0, 1]);
        f.extend([2, 0, 0, 0, 0, 1, 10, 99, 0, 1, 0, 0, 0, 0, 0, 0, 10, 99, 0, 2]);
        let mut out = [0u8; 64];
        let (n, _) = respond(&f, ME, IP, &mut out).unwrap();
        assert_eq!(n, 42);
        assert_eq!(&out[0..6], &[2, 0, 0, 0, 0, 1]);
        assert_eq!(&out[20..22], &[0, 2]);
        assert_eq!(&out[22..32], &[2, 0, 0, 0, 0, 2, 10, 99, 0, 2]);
        assert_eq!(&out[32..42], &[2, 0, 0, 0, 0, 1, 10, 99, 0, 1]);
    }

    #[test]
    fn icmp_echo_reply_checksums() {
        let mut ip = vec![0x45, 0, 0, 28 + 4, 0, 1, 0, 0, 64, 1, 0, 0, 10, 99, 0, 1, 10, 99, 0, 2];
        let c = checksum(&ip);
        ip[10..12].copy_from_slice(&c.to_be_bytes());
        let mut icmp = vec![8, 0, 0, 0, 0x12, 0x34, 0, 1, b'a', b'b', b'c', b'd'];
        let c = checksum(&icmp);
        icmp[2..4].copy_from_slice(&c.to_be_bytes());
        let mut f = vec![2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 8, 0];
        f.extend(ip);
        f.extend(icmp);
        let mut out = [0u8; 128];
        let (n, _) = respond(&f, ME, IP, &mut out).unwrap();
        assert_eq!(n, f.len());
        let r = &out[14..n];
        assert_eq!(checksum(&r[..20]), 0);
        assert_eq!(checksum(&r[20..]), 0);
        assert_eq!(r[20], 0);
        assert_eq!(&r[12..20], &[10, 99, 0, 2, 10, 99, 0, 1]);
        assert_eq!(&out[0..12], &[2, 0, 0, 0, 0, 1, 2, 0, 0, 0, 0, 2]);
    }
}
