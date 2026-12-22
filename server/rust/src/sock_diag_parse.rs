//! Zero-dependency `SOCK_DIAG` netlink attribute parser and loopback socket
//! classifier for AOSP `netd` (`SockDiag`).

use std::ptr;
use std::slice;

/// Size of Linux `struct nlmsghdr` in bytes.
pub const NLMSG_HDRLEN: usize = 16;

/// Size of Linux `struct inet_diag_msg` in bytes.
pub const INET_DIAG_MSG_LEN: usize = 72;

/// Size of Linux `struct rtattr` header (`rta_len: u16`, `rta_type: u16`).
pub const RTA_HDRLEN: usize = 4;

/// Netlink message type for `SOCK_DIAG_BY_FAMILY`.
pub const SOCK_DIAG_BY_FAMILY: u16 = 20;

/// `inet_diag` attribute containing `struct tcp_info`.
pub const INET_DIAG_INFO: u16 = 2;

/// `inet_diag` attribute containing socket `fwmark` (`u32`).
pub const INET_DIAG_MARK: u16 = 15;

/// IPv4 address family (`AF_INET`).
pub const AF_INET: u8 = 2;

/// IPv6 address family (`AF_INET6`).
pub const AF_INET6: u8 = 10;

const RTA_ALIGNTO: usize = 4;
const MAX_FFI_NLMSG_BYTES: usize = 65_536;
const MIN_INET_DIAG_NLMSG_LEN: usize = NLMSG_HDRLEN + INET_DIAG_MSG_LEN;
const IPV6_LOOPBACK: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

/// Parsed attributes extracted from a single `SOCK_DIAG_BY_FAMILY` netlink message.
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct InetDiagParsedAttrs {
    pub valid: u8,
    pub has_tcp_info: u8,
    pub has_mark: u8,
    pub _pad: u8,
    pub tcp_info_offset: u32,
    pub tcp_info_len: u32,
    pub fwmark: u32,
}

#[inline]
const fn rta_align(len: usize) -> usize {
    (len + (RTA_ALIGNTO - 1)) & !(RTA_ALIGNTO - 1)
}

#[inline]
fn is_v4_mapped_loopback(addr: &[u8; 16]) -> bool {
    addr[0..10] == [0u8; 10] && addr[10] == 0xff && addr[11] == 0xff && addr[12] == 127
}

/// Safely parses `INET_DIAG_INFO` and `INET_DIAG_MARK` attributes from a raw
/// `SOCK_DIAG_BY_FAMILY` netlink message buffer.
pub fn parse_inet_diag_attrs(nlmsg_bytes: &[u8]) -> InetDiagParsedAttrs {
    if nlmsg_bytes.len() < NLMSG_HDRLEN {
        return InetDiagParsedAttrs::default();
    }

    let nlmsg_len = u32::from_ne_bytes([
        nlmsg_bytes[0],
        nlmsg_bytes[1],
        nlmsg_bytes[2],
        nlmsg_bytes[3],
    ]) as usize;
    let nlmsg_type = u16::from_ne_bytes([nlmsg_bytes[4], nlmsg_bytes[5]]);

    if nlmsg_type != SOCK_DIAG_BY_FAMILY
        || nlmsg_len < MIN_INET_DIAG_NLMSG_LEN
        || nlmsg_len > nlmsg_bytes.len()
    {
        return InetDiagParsedAttrs::default();
    }

    let mut out = InetDiagParsedAttrs {
        valid: 1,
        ..InetDiagParsedAttrs::default()
    };

    let mut offset = MIN_INET_DIAG_NLMSG_LEN;
    while offset + RTA_HDRLEN <= nlmsg_len {
        let remaining = nlmsg_len - offset;
        let rta_len = u16::from_ne_bytes([nlmsg_bytes[offset], nlmsg_bytes[offset + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([nlmsg_bytes[offset + 2], nlmsg_bytes[offset + 3]]);

        if rta_len < RTA_HDRLEN || rta_len > remaining {
            break;
        }

        match rta_type {
            INET_DIAG_INFO => {
                out.has_tcp_info = 1;
                out.tcp_info_offset = (offset + RTA_HDRLEN) as u32;
                out.tcp_info_len = (rta_len - RTA_HDRLEN) as u32;
            }
            INET_DIAG_MARK if rta_len >= RTA_HDRLEN + 4 => {
                out.has_mark = 1;
                out.fwmark = u32::from_ne_bytes([
                    nlmsg_bytes[offset + 4],
                    nlmsg_bytes[offset + 5],
                    nlmsg_bytes[offset + 6],
                    nlmsg_bytes[offset + 7],
                ]);
            }
            _ => {}
        }

        let step = rta_align(rta_len);
        offset = offset.saturating_add(step);
    }

    out
}

/// Checks whether a socket endpoint pair is a loopback socket.
pub fn is_loopback_socket(family: u8, src: &[u8; 16], dst: &[u8; 16]) -> bool {
    match family {
        AF_INET => src[0] == 127 || dst[0] == 127 || src[0..4] == dst[0..4],
        AF_INET6 => {
            src == &IPV6_LOOPBACK
                || dst == &IPV6_LOOPBACK
                || is_v4_mapped_loopback(src)
                || is_v4_mapped_loopback(dst)
                || src == dst
        }
        _ => false,
    }
}

/// C FFI entry point for [`parse_inet_diag_attrs`].
///
/// # Safety
/// - `out` must be valid for writes of `InetDiagParsedAttrs` (or null).
/// - `nlh` must be valid for reads of `max_bytes` bytes (or `min(nlmsg_len, 65536)` if `max_bytes == 0`).
#[no_mangle]
pub unsafe extern "C" fn netd_rs_parse_inet_diag_attrs(
    nlh: *const u8,
    max_bytes: usize,
    out: *mut InetDiagParsedAttrs,
) -> bool {
    if out.is_null() {
        return false;
    }
    if nlh.is_null() {
        unsafe {
            out.write(InetDiagParsedAttrs::default());
        }
        return false;
    }

    let slice_len = if max_bytes == 0 {
        let len_bytes = unsafe { ptr::read_unaligned(nlh as *const [u8; 4]) };
        (u32::from_ne_bytes(len_bytes) as usize).min(MAX_FFI_NLMSG_BYTES)
    } else {
        max_bytes
    };

    let bytes = unsafe { slice::from_raw_parts(nlh, slice_len) };
    let parsed = parse_inet_diag_attrs(bytes);

    unsafe {
        out.write(parsed);
    }
    parsed.valid != 0
}

/// C FFI entry point for [`is_loopback_socket`].
///
/// # Safety
/// - `src` and `dst` must each be valid for reads of 16 bytes (or null).
#[no_mangle]
pub unsafe extern "C" fn netd_rs_is_loopback_socket(
    family: u8,
    src: *const u8,
    dst: *const u8,
) -> bool {
    if src.is_null() || dst.is_null() {
        return false;
    }

    let src_arr = unsafe { ptr::read_unaligned(src as *const [u8; 16]) };
    let dst_arr = unsafe { ptr::read_unaligned(dst as *const [u8; 16]) };
    is_loopback_socket(family, &src_arr, &dst_arr)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_nlmsg(nlmsg_type: u16, attrs: &[u8]) -> Vec<u8> {
        let total_len = MIN_INET_DIAG_NLMSG_LEN + attrs.len();
        let mut buf = vec![0u8; total_len];
        buf[0..4].copy_from_slice(&(total_len as u32).to_ne_bytes());
        buf[4..6].copy_from_slice(&nlmsg_type.to_ne_bytes());
        buf[MIN_INET_DIAG_NLMSG_LEN..].copy_from_slice(attrs);
        buf
    }

    fn append_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
        let rta_len = RTA_HDRLEN + payload.len();
        buf.extend_from_slice(&(rta_len as u16).to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(payload);
        let pad = rta_align(rta_len) - rta_len;
        buf.resize(buf.len() + pad, 0);
    }

    fn ipv4_addr(octets: [u8; 4]) -> [u8; 16] {
        let mut addr = [0u8; 16];
        addr[0..4].copy_from_slice(&octets);
        addr
    }

    fn v4_mapped_addr(octets: [u8; 4]) -> [u8; 16] {
        let mut addr = [0u8; 16];
        addr[10] = 0xff;
        addr[11] = 0xff;
        addr[12..16].copy_from_slice(&octets);
        addr
    }

    #[test]
    fn parse_valid_tcp_info_and_mark() {
        let mut attrs = Vec::new();
        let tcp_info_payload = [0x11u8, 0x22, 0x33, 0x44, 0x55];
        let expected_fwmark: u32 = 0x000d_0064;
        append_rta(&mut attrs, INET_DIAG_INFO, &tcp_info_payload);
        append_rta(&mut attrs, INET_DIAG_MARK, &expected_fwmark.to_ne_bytes());

        let msg = build_nlmsg(SOCK_DIAG_BY_FAMILY, &attrs);
        let parsed = parse_inet_diag_attrs(&msg);

        assert_eq!(parsed.valid, 1);
        assert_eq!(parsed.has_tcp_info, 1);
        assert_eq!(parsed.tcp_info_offset, (MIN_INET_DIAG_NLMSG_LEN + RTA_HDRLEN) as u32);
        assert_eq!(parsed.tcp_info_len, tcp_info_payload.len() as u32);
        assert_eq!(parsed.has_mark, 1);
        assert_eq!(parsed.fwmark, expected_fwmark);

        let mut ffi_out = InetDiagParsedAttrs::default();
        let ok = unsafe {
            netd_rs_parse_inet_diag_attrs(msg.as_ptr(), msg.len(), &mut ffi_out as *mut _)
        };
        assert!(ok);
        assert_eq!(ffi_out, parsed);

        let mut ffi_out_zero = InetDiagParsedAttrs::default();
        let ok_zero = unsafe {
            netd_rs_parse_inet_diag_attrs(msg.as_ptr(), 0, &mut ffi_out_zero as *mut _)
        };
        assert!(ok_zero);
        assert_eq!(ffi_out_zero, parsed);
    }

    #[test]
    fn reject_nlmsg_len_underflow() {
        for bad_len in [0u32, 16, 40, 87] {
            let mut buf = vec![0u8; 128];
            buf[0..4].copy_from_slice(&bad_len.to_ne_bytes());
            buf[4..6].copy_from_slice(&SOCK_DIAG_BY_FAMILY.to_ne_bytes());

            let parsed = parse_inet_diag_attrs(&buf);
            assert_eq!(parsed.valid, 0, "expected invalid for nlmsg_len={bad_len}");
            assert_eq!(parsed.has_tcp_info, 0);
            assert_eq!(parsed.has_mark, 0);
        }
    }

    #[test]
    fn reject_wrong_nlmsg_type() {
        let msg = build_nlmsg(3, &[]);
        let parsed = parse_inet_diag_attrs(&msg);
        assert_eq!(parsed.valid, 0);
    }

    #[test]
    fn ignore_truncated_inet_diag_mark() {
        let mut attrs = Vec::new();
        append_rta(&mut attrs, INET_DIAG_MARK, &[0xaa, 0xbb]);

        let msg = build_nlmsg(SOCK_DIAG_BY_FAMILY, &attrs);
        let parsed = parse_inet_diag_attrs(&msg);

        assert_eq!(parsed.valid, 1);
        assert_eq!(parsed.has_mark, 0);
        assert_eq!(parsed.fwmark, 0);

        let mut bad_attrs = Vec::new();
        bad_attrs.extend_from_slice(&64u16.to_ne_bytes());
        bad_attrs.extend_from_slice(&INET_DIAG_MARK.to_ne_bytes());
        bad_attrs.extend_from_slice(&0x1234_5678u32.to_ne_bytes());
        let bad_msg = build_nlmsg(SOCK_DIAG_BY_FAMILY, &bad_attrs);
        let parsed_bad = parse_inet_diag_attrs(&bad_msg);
        assert_eq!(parsed_bad.valid, 1);
        assert_eq!(parsed_bad.has_mark, 0);
    }

    #[test]
    fn ipv4_loopback_127_0_0_1() {
        let lo = ipv4_addr([127, 0, 0, 1]);
        let ext = ipv4_addr([8, 8, 8, 8]);
        assert!(is_loopback_socket(AF_INET, &lo, &ext));
        assert!(is_loopback_socket(AF_INET, &ext, &lo));
    }

    #[test]
    fn ipv4_same_src_and_dst_is_loopback() {
        let a = ipv4_addr([192, 168, 1, 42]);
        let mut b = ipv4_addr([192, 168, 1, 42]);
        b[15] = 0xff;
        assert!(is_loopback_socket(AF_INET, &a, &b));
    }

    #[test]
    fn ipv6_loopback_colon_colon_1() {
        let ext = [0x20, 0x01, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88];
        assert!(is_loopback_socket(AF_INET6, &IPV6_LOOPBACK, &ext));
        assert!(is_loopback_socket(AF_INET6, &ext, &IPV6_LOOPBACK));
    }

    #[test]
    fn ipv6_v4_mapped_loopback() {
        let mapped_lo = v4_mapped_addr([127, 0, 0, 1]);
        let mapped_ext = v4_mapped_addr([1, 1, 1, 1]);
        assert!(is_loopback_socket(AF_INET6, &mapped_lo, &mapped_ext));
        assert!(is_loopback_socket(AF_INET6, &mapped_ext, &mapped_lo));
    }

    #[test]
    fn non_loopback_ipv4_ipv6_and_unknown_family() {
        let v4_a = ipv4_addr([10, 0, 0, 1]);
        let v4_b = ipv4_addr([8, 8, 4, 4]);
        assert!(!is_loopback_socket(AF_INET, &v4_a, &v4_b));

        let v6_a = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let v6_b = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
        assert!(!is_loopback_socket(AF_INET6, &v6_a, &v6_b));

        assert!(!is_loopback_socket(1, &IPV6_LOOPBACK, &IPV6_LOOPBACK));
    }

    #[test]
    fn ffi_null_pointer_safety() {
        let mut out = InetDiagParsedAttrs {
            valid: 1,
            ..InetDiagParsedAttrs::default()
        };
        assert!(!unsafe { netd_rs_parse_inet_diag_attrs(ptr::null(), 128, &mut out as *mut _) });
        assert_eq!(out.valid, 0);
        assert!(!unsafe { netd_rs_parse_inet_diag_attrs(ptr::null(), 128, ptr::null_mut()) });

        let lo = ipv4_addr([127, 0, 0, 1]);
        assert!(!unsafe { netd_rs_is_loopback_socket(AF_INET, ptr::null(), lo.as_ptr()) });
        assert!(!unsafe { netd_rs_is_loopback_socket(AF_INET, lo.as_ptr(), ptr::null()) });
        assert!(unsafe { netd_rs_is_loopback_socket(AF_INET, lo.as_ptr(), lo.as_ptr()) });
    }
}
