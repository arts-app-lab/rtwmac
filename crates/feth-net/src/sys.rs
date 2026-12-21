//! Raw ioctl numbers and struct layouts.
//!
//! Public ones come from the macOS SDK (`sys/sockio.h`, `net/if.h`, `net/bpf.h`); the values
//! below were printed from a C program compiled against MacOSX27.2.sdk and are asserted in the
//! tests. `if_fake_request` and the `IF_FAKE_*` commands are not in the SDK: they come from
//! XNU `bsd/net/if_fake_var.h` (apple-oss-distributions/xnu, main).

use libc::{c_ulong, c_void};

pub const IFNAMSIZ: usize = 16;

// sys/sockio.h
pub const SIOCSIFFLAGS: c_ulong = 0x8020_6910; // _IOW('i', 16, struct ifreq)
pub const SIOCGIFFLAGS: c_ulong = 0xc020_6911; // _IOWR('i', 17, struct ifreq)
pub const SIOCSIFMTU: c_ulong = 0x8020_6934; // _IOW('i', 52, struct ifreq)
pub const SIOCSIFLLADDR: c_ulong = 0x8020_693c; // _IOW('i', 60, struct ifreq)
pub const SIOCIFDESTROY: c_ulong = 0x8020_6979; // _IOW('i', 121, struct ifreq)
pub const SIOCIFCREATE2: c_ulong = 0xc020_697a; // _IOWR('i', 122, struct ifreq)
pub const SIOCSDRVSPEC: c_ulong = 0x8028_697b; // _IOW('i', 123, struct ifdrv)
pub const SIOCGDRVSPEC: c_ulong = 0xc028_697b; // _IOWR('i', 123, struct ifdrv)

// net/bpf.h
pub const BIOCSBLEN: c_ulong = 0xc004_4266; // _IOWR('B', 102, u_int)
pub const BIOCGBLEN: c_ulong = 0x4004_4266; // _IOR('B', 102, u_int)
pub const BIOCPROMISC: c_ulong = 0x2000_4269; // _IO('B', 105)
pub const BIOCGDLT: c_ulong = 0x4004_426a; // _IOR('B', 106, u_int)
pub const BIOCSETIF: c_ulong = 0x8020_426c; // _IOW('B', 108, struct ifreq)
pub const BIOCIMMEDIATE: c_ulong = 0x8004_4270; // _IOW('B', 112, u_int)
pub const BIOCSHDRCMPLT: c_ulong = 0x8004_4275; // _IOW('B', 117, u_int)
pub const BIOCSSEESENT: c_ulong = 0x8004_4277; // _IOW('B', 119, u_int)
pub const BIOCGSTATS: c_ulong = 0x4008_426f; // _IOR('B', 111, struct bpf_stat)
pub const DLT_EN10MB: u32 = 1;

/// `BPF_ALIGNMENT` is `sizeof(int32_t)` on Darwin.
pub const BPF_ALIGNMENT: usize = 4;
pub const fn bpf_wordalign(x: usize) -> usize {
    (x + (BPF_ALIGNMENT - 1)) & !(BPF_ALIGNMENT - 1)
}
/// `struct bpf_hdr` on LP64 Darwin: `timeval32 bh_tstamp` (8), `bh_caplen` (u32 @8),
/// `bh_datalen` (u32 @12), `bh_hdrlen` (u16 @16), padded to 20.
#[allow(dead_code)] // documented layout, asserted in tests
pub const BPF_HDR_SIZE: usize = 20;
pub const BH_CAPLEN_OFF: usize = 8;
#[allow(dead_code)]
pub const BH_DATALEN_OFF: usize = 12;
pub const BH_HDRLEN_OFF: usize = 16;
/// Minimum bytes needed to read the fields we use.
pub const BH_MIN: usize = BH_HDRLEN_OFF + 2;

pub const IFF_UP: i16 = 0x1;

/// `struct ifreq` (32 bytes): name + 16-byte union.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IfReq {
    pub name: [u8; IFNAMSIZ],
    pub u: IfrIfru,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub union IfrIfru {
    pub addr: libc::sockaddr,
    pub flags: i16,
    pub mtu: i32,
    pub data: *mut c_void,
    pub raw: [u8; 16],
}

impl IfReq {
    pub fn new(name: &str) -> Self {
        Self { name: ifname(name), u: IfrIfru { raw: [0; 16] } }
    }
}

/// `struct ifdrv` from net/if.h, declared under `#pragma pack(4)` (40 bytes on LP64).
#[repr(C, packed(4))]
#[derive(Clone, Copy)]
pub struct IfDrv {
    pub name: [u8; IFNAMSIZ],
    pub cmd: c_ulong,
    pub len: usize,
    pub data: *mut c_void,
}

// XNU bsd/net/if_fake_var.h
pub const IF_FAKE_S_CMD_SET_PEER: c_ulong = 1;
pub const IF_FAKE_G_CMD_GET_PEER: c_ulong = 1;
#[allow(dead_code)]
pub const IF_FAKE_MEDIA_LIST_MAX: usize = 27;

/// `struct if_fake_request`: `uint64_t iffr_reserved[4]` (must be zero, the kernel rejects
/// anything else with EINVAL) followed by a 128-byte union whose first member is the
/// peer name (`iffru_peer_name[IFNAMSIZ]`). The kernel copies in exactly
/// `sizeof(struct if_fake_request)` = 160 and requires `ifd_len >= 160`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IfFakeRequest {
    pub reserved: [u64; 4],
    pub u: [u8; 128],
}

impl IfFakeRequest {
    pub fn zeroed() -> Self {
        Self { reserved: [0; 4], u: [0; 128] }
    }
    pub fn with_peer(peer: &str) -> Self {
        let mut r = Self::zeroed();
        r.u[..IFNAMSIZ].copy_from_slice(&ifname(peer));
        r
    }
    pub fn peer_name(&self) -> String {
        let n = self.u[..IFNAMSIZ].iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
        String::from_utf8_lossy(&self.u[..n]).into_owned()
    }
}

/// NUL-padded interface name; names longer than 15 bytes are truncated (callers validate).
pub fn ifname(name: &str) -> [u8; IFNAMSIZ] {
    let mut out = [0u8; IFNAMSIZ];
    let b = name.as_bytes();
    let n = b.len().min(IFNAMSIZ - 1);
    out[..n].copy_from_slice(&b[..n]);
    out
}

pub fn ifname_str(name: &[u8; IFNAMSIZ]) -> String {
    let n = name.iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ);
    String::from_utf8_lossy(&name[..n]).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::{align_of, offset_of, size_of};

    // Values printed by a C program built against MacOSX27.2.sdk (see module docs).
    #[test]
    fn ioctl_numbers_match_sdk() {
        // _IOC(inout, group, num, len) = inout | (len & 0x1fff) << 16 | group << 8 | num
        const fn ioc(inout: u32, g: u8, n: u8, len: usize) -> c_ulong {
            (inout as c_ulong) | (((len & 0x1fff) as c_ulong) << 16) | ((g as c_ulong) << 8) | n as c_ulong
        }
        const OUT: u32 = 0x4000_0000; // IOC_OUT
        const IN: u32 = 0x8000_0000; // IOC_IN
        const VOID: u32 = 0x2000_0000;
        let ifreq = size_of::<IfReq>();
        let ifdrv = size_of::<IfDrv>();
        assert_eq!(SIOCSIFFLAGS, ioc(IN, b'i', 16, ifreq));
        assert_eq!(SIOCGIFFLAGS, ioc(IN | OUT, b'i', 17, ifreq));
        assert_eq!(SIOCSIFMTU, ioc(IN, b'i', 52, ifreq));
        assert_eq!(SIOCSIFLLADDR, ioc(IN, b'i', 60, ifreq));
        assert_eq!(SIOCIFDESTROY, ioc(IN, b'i', 121, ifreq));
        assert_eq!(SIOCIFCREATE2, ioc(IN | OUT, b'i', 122, ifreq));
        assert_eq!(SIOCSDRVSPEC, ioc(IN, b'i', 123, ifdrv));
        assert_eq!(SIOCGDRVSPEC, ioc(IN | OUT, b'i', 123, ifdrv));
        assert_eq!(BIOCSBLEN, ioc(IN | OUT, b'B', 102, 4));
        assert_eq!(BIOCGBLEN, ioc(OUT, b'B', 102, 4));
        assert_eq!(BIOCPROMISC, ioc(VOID, b'B', 105, 0));
        assert_eq!(BIOCGDLT, ioc(OUT, b'B', 106, 4));
        assert_eq!(BIOCSETIF, ioc(IN, b'B', 108, ifreq));
        assert_eq!(BIOCIMMEDIATE, ioc(IN, b'B', 112, 4));
        assert_eq!(BIOCSHDRCMPLT, ioc(IN, b'B', 117, 4));
        assert_eq!(BIOCSSEESENT, ioc(IN, b'B', 119, 4));
        assert_eq!(BIOCGSTATS, ioc(OUT, b'B', 111, 8));
        // Cross-check with libc where it defines them.
        assert_eq!(BIOCSETIF, libc::BIOCSETIF as c_ulong);
        assert_eq!(BIOCIMMEDIATE, libc::BIOCIMMEDIATE as c_ulong);
        assert_eq!(BIOCSBLEN, libc::BIOCSBLEN as c_ulong);
        assert_eq!(BIOCGBLEN, libc::BIOCGBLEN as c_ulong);
        assert_eq!(SIOCIFDESTROY, libc::SIOCIFDESTROY as c_ulong);
        assert_eq!(SIOCSIFFLAGS, libc::SIOCSIFFLAGS as c_ulong);
    }

    #[test]
    fn ifreq_layout() {
        assert_eq!(size_of::<IfReq>(), 32);
        assert_eq!(offset_of!(IfReq, u), 16);
        assert_eq!(size_of::<IfrIfru>(), 16);
        assert_eq!(align_of::<IfReq>(), 8);
    }

    #[test]
    fn ifdrv_layout() {
        assert_eq!(size_of::<IfDrv>(), 40);
        assert_eq!(offset_of!(IfDrv, cmd), 16);
        assert_eq!(offset_of!(IfDrv, len), 24);
        assert_eq!(offset_of!(IfDrv, data), 32);
    }

    #[test]
    fn if_fake_request_layout() {
        // union { char buf[128]; struct if_fake_media; char peer[16]; uint32_t stall; }
        // if_fake_media = int32 + uint32 + uint32[3] + int32[27] = 128 bytes.
        assert_eq!(4 + 4 + 12 + 4 * IF_FAKE_MEDIA_LIST_MAX, 128);
        assert_eq!(size_of::<IfFakeRequest>(), 160);
        assert_eq!(offset_of!(IfFakeRequest, u), 32);
        let r = IfFakeRequest::with_peer("feth12");
        assert_eq!(&r.u[..7], b"feth12\0");
        assert_eq!(r.reserved, [0; 4]);
        assert_eq!(r.peer_name(), "feth12");
    }

    #[test]
    fn bpf_hdr_layout() {
        assert_eq!(BPF_HDR_SIZE, 20);
        assert_eq!(bpf_wordalign(18), 20);
        assert_eq!(bpf_wordalign(20), 20);
        assert_eq!(bpf_wordalign(81), 84);
        assert_eq!(size_of::<libc::bpf_hdr>(), BPF_HDR_SIZE);
        assert_eq!(offset_of!(libc::bpf_hdr, bh_caplen), BH_CAPLEN_OFF);
        assert_eq!(offset_of!(libc::bpf_hdr, bh_datalen), BH_DATALEN_OFF);
        assert_eq!(offset_of!(libc::bpf_hdr, bh_hdrlen), BH_HDRLEN_OFF);
    }

    #[test]
    fn ifname_roundtrip() {
        assert_eq!(ifname_str(&ifname("feth0")), "feth0");
        assert_eq!(ifname("0123456789abcdefXYZ")[15], 0);
    }
}
