//! Zero-dependency, zero-allocation IPv4/IPv6 CIDR prefix parsing, containment
//! checks, and RFC 5952 formatting matching AOSP `NetdConstants::parsePrefix`.

use core::ffi::c_char;
use std::ffi::CStr;
use std::net::{Ipv4Addr, Ipv6Addr};

/// Linux `AF_INET` address family constant.
pub const AF_INET: u8 = 2;
/// Linux `AF_INET6` address family constant.
pub const AF_INET6: u8 = 10;

/// Negative `-EFAULT` errno return code (null pointer).
pub const EFAULT: i32 = -14;
/// Negative `-EINVAL` errno return code (invalid syntax or out-of-range prefix length).
pub const EINVAL: i32 = -22;
/// Negative `-ENOSPC` errno return code (output buffer too small).
pub const ENOSPC: i32 = -28;

/// Strictly parses an unsigned base-10 `u8` with no whitespace, sign, or non-digits.
fn parse_u8_strict(s: &str) -> Result<u8, i32> {
    let bytes = s.as_bytes();
    if bytes.is_empty() {
        return Err(EINVAL);
    }
    let mut val: u16 = 0;
    for &b in bytes {
        if !b.is_ascii_digit() {
            return Err(EINVAL);
        }
        val = val * 10 + u16::from(b - b'0');
        if val > 255 {
            return Err(EINVAL);
        }
    }
    Ok(val as u8)
}

/// Parses an IPv4 or IPv6 CIDR prefix string (`"<addr>/<len>"`) without heap
/// allocation, matching AOSP `NetdConstants::parsePrefix` semantics.
pub fn parse_prefix_str(prefix: &str, out_addr: &mut [u8]) -> Result<(u8, u8, usize), i32> {
    let (addr_str, len_str) = prefix.split_once('/').ok_or(EINVAL)?;
    if addr_str.is_empty() || len_str.is_empty() {
        return Err(EINVAL);
    }

    let prefix_len = parse_u8_strict(len_str)?;

    if let Ok(v4) = addr_str.parse::<Ipv4Addr>() {
        if prefix_len > 32 {
            return Err(EINVAL);
        }
        if out_addr.len() < 4 {
            return Err(ENOSPC);
        }
        out_addr[..4].copy_from_slice(&v4.octets());
        return Ok((AF_INET, prefix_len, 4));
    }

    if addr_str.contains('%') {
        return Err(EINVAL);
    }

    if let Ok(v6) = addr_str.parse::<Ipv6Addr>() {
        if prefix_len > 128 {
            return Err(EINVAL);
        }
        if out_addr.len() < 16 {
            return Err(ENOSPC);
        }
        out_addr[..16].copy_from_slice(&v6.octets());
        return Ok((AF_INET6, prefix_len, 16));
    }

    Err(EINVAL)
}

/// Returns `true` if IPv4 address `addr_be` falls within `net_be/prefix_len`.
pub fn cidr_contains_v4(net_be: u32, prefix_len: u8, addr_be: u32) -> bool {
    if prefix_len > 32 {
        return false;
    }
    if prefix_len == 0 {
        return true;
    }
    let mask = (!0u32 << (32 - prefix_len)).to_be();
    ((net_be ^ addr_be) & mask) == 0
}

/// Returns `true` if IPv6 address `addr` falls within `net/prefix_len`.
pub fn cidr_contains_v6(net: &[u8; 16], prefix_len: u8, addr: &[u8; 16]) -> bool {
    if prefix_len > 128 {
        return false;
    }
    if prefix_len == 0 {
        return true;
    }
    let mask = !0u128 << (128 - prefix_len);
    let net_val = u128::from_be_bytes(*net);
    let addr_val = u128::from_be_bytes(*addr);
    ((net_val ^ addr_val) & mask) == 0
}

fn write_dec_u8(out: &mut [u8], val: u8) -> usize {
    if val >= 100 {
        out[0] = b'0' + (val / 100);
        out[1] = b'0' + ((val / 10) % 10);
        out[2] = b'0' + (val % 10);
        3
    } else if val >= 10 {
        out[0] = b'0' + (val / 10);
        out[1] = b'0' + (val % 10);
        2
    } else {
        out[0] = b'0' + val;
        1
    }
}

fn write_ipv4_into(out: &mut [u8], bytes: [u8; 4]) -> usize {
    let mut pos = 0;
    for (i, &octet) in bytes.iter().enumerate() {
        if i > 0 {
            out[pos] = b'.';
            pos += 1;
        }
        pos += write_dec_u8(&mut out[pos..], octet);
    }
    pos
}

fn write_hex_u16(out: &mut [u8], val: u16) -> usize {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if val == 0 {
        out[0] = b'0';
        return 1;
    }
    let mut tmp = [0u8; 4];
    let mut n = 0;
    let mut v = val;
    while v > 0 {
        tmp[n] = HEX[(v & 0x0f) as usize];
        v >>= 4;
        n += 1;
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    n
}

fn copy_formatted(src: &[u8], out: &mut [u8]) -> usize {
    if out.len() < src.len() {
        if !out.is_empty() {
            out[0] = 0;
        }
        return 0;
    }
    out[..src.len()].copy_from_slice(src);
    if out.len() > src.len() {
        out[src.len()] = 0;
    }
    src.len()
}

/// Formats an IPv4 address into `out` without heap allocation.
pub fn format_ipv4(bytes: [u8; 4], out: &mut [u8]) -> usize {
    let mut buf = [0u8; 16];
    let len = write_ipv4_into(&mut buf, bytes);
    copy_formatted(&buf[..len], out)
}

/// Formats an IPv6 address into `out` in RFC 5952 canonical form without heap
/// allocation.
pub fn format_ipv6(bytes: [u8; 16], out: &mut [u8]) -> usize {
    let mut hextets = [0u16; 8];
    for i in 0..8 {
        hextets[i] = u16::from_be_bytes([bytes[2 * i], bytes[2 * i + 1]]);
    }

    let mut buf = [0u8; 46];
    let mut pos = 0;

    if hextets[0] == 0
        && hextets[1] == 0
        && hextets[2] == 0
        && hextets[3] == 0
        && hextets[4] == 0
        && hextets[5] == 0xffff
    {
        let prefix = b"::ffff:";
        buf[..prefix.len()].copy_from_slice(prefix);
        pos = prefix.len();
        pos += write_ipv4_into(&mut buf[pos..], [bytes[12], bytes[13], bytes[14], bytes[15]]);
    } else {
        let mut best_start = 8usize;
        let mut best_len = 0usize;
        let mut cur_start = 0usize;
        let mut cur_len = 0usize;

        for (i, &h) in hextets.iter().enumerate() {
            if h == 0 {
                if cur_len == 0 {
                    cur_start = i;
                }
                cur_len += 1;
                if cur_len > best_len && cur_len >= 2 {
                    best_start = cur_start;
                    best_len = cur_len;
                }
            } else {
                cur_len = 0;
            }
        }

        let mut i = 0usize;
        while i < 8 {
            if i == best_start {
                buf[pos] = b':';
                buf[pos + 1] = b':';
                pos += 2;
                i += best_len;
                continue;
            }
            if i > 0 && i != best_start + best_len {
                buf[pos] = b':';
                pos += 1;
            }
            pos += write_hex_u16(&mut buf[pos..], hextets[i]);
            i += 1;
        }
    }

    copy_formatted(&buf[..pos], out)
}

/// C FFI entry point matching `NetdConstants::parsePrefix`.
///
/// # Safety
/// - `prefix` must be a valid, NUL-terminated C string if non-null.
/// - `family` and `prefixlen` must be valid, writable pointers if non-null.
/// - `address` must be valid for writes of at least `size` bytes when `size > 0`.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_parse_prefix(
    prefix: *const c_char,
    family: *mut u8,
    address: *mut u8,
    size: i32,
    prefixlen: *mut u8,
) -> i32 {
    if prefix.is_null() || family.is_null() || address.is_null() || prefixlen.is_null() {
        return EFAULT;
    }

    let c_str = unsafe { CStr::from_ptr(prefix) };
    let prefix_str = match c_str.to_str() {
        Ok(s) => s,
        Err(_) => return EINVAL,
    };

    let mut tmp = [0u8; 16];
    let (fam, plen, raw_len) = match parse_prefix_str(prefix_str, &mut tmp) {
        Ok(v) => v,
        Err(e) => return e,
    };

    if size < 0 || (size as usize) < raw_len {
        return ENOSPC;
    }

    unsafe {
        *family = fam;
        *prefixlen = plen;
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), address, raw_len);
    }

    raw_len as i32
}

/// C FFI entry point for IPv4 CIDR containment checks.
///
/// # Safety
/// Safe to call with any bit patterns; `net_be` and `addr_be` are in network byte order.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_cidr_contains_v4(
    net_be: u32,
    prefix_len: u8,
    addr_be: u32,
) -> bool {
    cidr_contains_v4(net_be, prefix_len, addr_be)
}

/// C FFI entry point for IPv6 CIDR containment checks.
///
/// # Safety
/// If non-null, `net` and `addr` must each point to at least 16 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_cidr_contains_v6(
    net: *const u8,
    prefix_len: u8,
    addr: *const u8,
) -> bool {
    if net.is_null() || addr.is_null() {
        return false;
    }

    let mut net_bytes = [0u8; 16];
    let mut addr_bytes = [0u8; 16];
    unsafe {
        core::ptr::copy_nonoverlapping(net, net_bytes.as_mut_ptr(), 16);
        core::ptr::copy_nonoverlapping(addr, addr_bytes.as_mut_ptr(), 16);
    }

    cidr_contains_v6(&net_bytes, prefix_len, &addr_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    fn ipv4_be(octets: [u8; 4]) -> u32 {
        u32::from_ne_bytes(octets)
    }

    #[test]
    fn parse_ipv4_valid_prefixes() {
        let mut buf = [0u8; 16];

        assert_eq!(parse_prefix_str("0.0.0.0/0", &mut buf), Ok((AF_INET, 0, 4)));
        assert_eq!(&buf[..4], &[0, 0, 0, 0]);

        assert_eq!(
            parse_prefix_str("192.168.10.0/24", &mut buf),
            Ok((AF_INET, 24, 4))
        );
        assert_eq!(&buf[..4], &[192, 168, 10, 0]);

        assert_eq!(
            parse_prefix_str("255.255.255.255/32", &mut buf),
            Ok((AF_INET, 32, 4))
        );
        assert_eq!(&buf[..4], &[255, 255, 255, 255]);
    }

    #[test]
    fn parse_ipv6_valid_prefixes() {
        let mut buf = [0u8; 16];

        assert_eq!(parse_prefix_str("::/0", &mut buf), Ok((AF_INET6, 0, 16)));
        assert_eq!(buf, [0u8; 16]);

        assert_eq!(
            parse_prefix_str("2001:db8::/32", &mut buf),
            Ok((AF_INET6, 32, 16))
        );
        assert_eq!(
            buf,
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]
        );

        assert_eq!(
            parse_prefix_str("::1/128", &mut buf),
            Ok((AF_INET6, 128, 16))
        );
        assert_eq!(buf, [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }

    #[test]
    fn parse_invalid_prefixes_return_einval() {
        let mut buf = [0u8; 16];
        let invalid_cases = [
            "",
            "192.168.1.1",
            "192.168.1.1/",
            "/24",
            "192.168.1.1/ 24",
            "192.168.1.1/24 ",
            "192.168.1.1/+24",
            "192.168.1.1/-1",
            "192.168.1.1/abc",
            "192.168.1.1/33",
            "192.168.1.1/256",
            "2001:db8::/129",
            "2001:db8::/256",
            "fe80::1%eth0/64",
            "not.an.ip/16",
            "10.0.0.1/8/16",
        ];
        for case in invalid_cases {
            assert_eq!(
                parse_prefix_str(case, &mut buf),
                Err(EINVAL),
                "expected EINVAL for {case:?}"
            );
        }
    }

    #[test]
    fn parse_small_buffer_returns_enospc() {
        let mut v4_small = [0u8; 3];
        assert_eq!(parse_prefix_str("10.0.0.0/8", &mut v4_small), Err(ENOSPC));

        let mut v6_small = [0u8; 15];
        assert_eq!(parse_prefix_str("2001:db8::/32", &mut v6_small), Err(ENOSPC));
    }

    #[test]
    fn ffi_parse_prefix_success_and_errors() {
        let mut family = 0u8;
        let mut prefixlen = 0u8;
        let mut addr = [0u8; 16];

        let valid_v4 = CString::new("10.20.30.0/24").unwrap();
        let rc = unsafe {
            netd_rs_parse_prefix(
                valid_v4.as_ptr(),
                &mut family,
                addr.as_mut_ptr(),
                16,
                &mut prefixlen,
            )
        };
        assert_eq!(rc, 4);
        assert_eq!(family, AF_INET);
        assert_eq!(prefixlen, 24);
        assert_eq!(&addr[..4], &[10, 20, 30, 0]);

        let rc_null_prefix = unsafe {
            netd_rs_parse_prefix(
                core::ptr::null(),
                &mut family,
                addr.as_mut_ptr(),
                16,
                &mut prefixlen,
            )
        };
        assert_eq!(rc_null_prefix, EFAULT);

        let rc_null_addr = unsafe {
            netd_rs_parse_prefix(
                valid_v4.as_ptr(),
                &mut family,
                core::ptr::null_mut(),
                16,
                &mut prefixlen,
            )
        };
        assert_eq!(rc_null_addr, EFAULT);

        let rc_enospc = unsafe {
            netd_rs_parse_prefix(
                valid_v4.as_ptr(),
                &mut family,
                addr.as_mut_ptr(),
                3,
                &mut prefixlen,
            )
        };
        assert_eq!(rc_enospc, ENOSPC);

        let bad = CString::new("10.0.0.1/33").unwrap();
        let rc_einval = unsafe {
            netd_rs_parse_prefix(
                bad.as_ptr(),
                &mut family,
                addr.as_mut_ptr(),
                16,
                &mut prefixlen,
            )
        };
        assert_eq!(rc_einval, EINVAL);
    }

    #[test]
    fn cidr_contains_v4_edges_and_ffi() {
        let net = ipv4_be([192, 168, 1, 0]);
        let inside = ipv4_be([192, 168, 1, 200]);
        let outside = ipv4_be([192, 168, 2, 1]);

        assert!(cidr_contains_v4(net, 0, outside));
        assert!(cidr_contains_v4(net, 24, inside));
        assert!(!cidr_contains_v4(net, 24, outside));
        assert!(cidr_contains_v4(inside, 32, inside));
        assert!(!cidr_contains_v4(inside, 32, net));
        assert!(!cidr_contains_v4(net, 33, net));

        assert!(unsafe { netd_rs_cidr_contains_v4(net, 24, inside) });
        assert!(!unsafe { netd_rs_cidr_contains_v4(net, 24, outside) });
    }

    #[test]
    fn cidr_contains_v6_edges_and_ffi() {
        let net = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let inside = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 42];
        let outside = [0x20, 0x01, 0x0d, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];

        assert!(cidr_contains_v6(&net, 0, &outside));
        assert!(cidr_contains_v6(&net, 32, &inside));
        assert!(!cidr_contains_v6(&net, 32, &outside));
        assert!(cidr_contains_v6(&inside, 128, &inside));
        assert!(!cidr_contains_v6(&inside, 128, &net));
        assert!(!cidr_contains_v6(&net, 129, &net));

        assert!(unsafe { netd_rs_cidr_contains_v6(net.as_ptr(), 32, inside.as_ptr()) });
        assert!(!unsafe { netd_rs_cidr_contains_v6(core::ptr::null(), 32, inside.as_ptr()) });
        assert!(!unsafe { netd_rs_cidr_contains_v6(net.as_ptr(), 32, core::ptr::null()) });
    }

    #[test]
    fn format_ipv4_canonical_and_bounds() {
        let mut buf = [0xAAu8; 16];
        let n = format_ipv4([192, 168, 0, 1], &mut buf);
        assert_eq!(n, 11);
        assert_eq!(&buf[..n], b"192.168.0.1");
        assert_eq!(buf[n], 0);

        let mut exact = [0u8; 7];
        assert_eq!(format_ipv4([0, 0, 0, 0], &mut exact), 7);
        assert_eq!(&exact, b"0.0.0.0");

        let mut tiny = [0xFFu8; 6];
        assert_eq!(format_ipv4([0, 0, 0, 0], &mut tiny), 0);
        assert_eq!(tiny[0], 0);
    }

    #[test]
    fn format_ipv6_rfc5952_cases() {
        let cases: &[([u8; 16], &str)] = &[
            ([0; 16], "::"),
            ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], "::1"),
            (
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1],
                "2001:db8:0:1:1:1:1:1",
            ),
            (
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1],
                "2001:db8::1:0:0:1",
            ),
            (
                [0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 1],
                "0:0:1::1:1",
            ),
            (
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                "2001:db8::",
            ),
            (
                [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 192, 0, 2, 128],
                "::ffff:192.0.2.128",
            ),
            (
                [0xff; 16],
                "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            ),
        ];

        for &(bytes, expected) in cases {
            let mut buf = [0xAAu8; 46];
            let n = format_ipv6(bytes, &mut buf);
            assert_eq!(n, expected.len(), "length mismatch for {expected}");
            assert_eq!(&buf[..n], expected.as_bytes());
            assert_eq!(buf[n], 0);
        }

        let mut tiny = [0xFFu8; 4];
        assert_eq!(format_ipv6([0xff; 16], &mut tiny), 0);
        assert_eq!(tiny[0], 0);
    }
}
