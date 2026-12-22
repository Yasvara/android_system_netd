//! Zero-dependency L3/L4 packet header parser for AOSP `WakeupController`.

use std::fmt::{self, Write as _};
use std::net::{Ipv4Addr, Ipv6Addr};

pub const ETH_P_IP: u16 = 0x0800;
pub const ETH_P_IPV6: u16 = 0x86DD;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;
pub const AF_INET: u8 = 2;
pub const AF_INET6: u8 = 10;

const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV6_HEADER_LEN: usize = 40;
const TCP_MIN_HEADER_LEN: usize = 20;
const UDP_HEADER_LEN: usize = 8;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WakeupPacketInfo {
    pub valid: u8,
    pub family: u8,
    pub ip_next_header: i32,
    pub src_port: i32,
    pub dst_port: i32,
    pub src_ip_bytes: [u8; 16],
    pub dst_ip_bytes: [u8; 16],
    pub src_ip_str: [u8; 46],
    pub dst_ip_str: [u8; 46],
}

impl Default for WakeupPacketInfo {
    fn default() -> Self {
        Self {
            valid: 0,
            family: 0,
            ip_next_header: -1,
            src_port: -1,
            dst_port: -1,
            src_ip_bytes: [0u8; 16],
            dst_ip_bytes: [0u8; 16],
            src_ip_str: [0u8; 46],
            dst_ip_str: [0u8; 46],
        }
    }
}

struct FixedCStringWriter<'a> {
    buf: &'a mut [u8],
    pos: usize,
}

impl<'a> FixedCStringWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        if !buf.is_empty() {
            buf[0] = 0;
        }
        Self { buf, pos: 0 }
    }
}

impl fmt::Write for FixedCStringWriter<'_> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        if self.buf.is_empty() {
            return Err(fmt::Error);
        }
        let max_len = self.buf.len() - 1;
        let bytes = s.as_bytes();
        let avail = max_len.saturating_sub(self.pos);
        let to_copy = bytes.len().min(avail);
        self.buf[self.pos..self.pos + to_copy].copy_from_slice(&bytes[..to_copy]);
        self.pos += to_copy;
        self.buf[self.pos] = 0;
        if to_copy < bytes.len() {
            Err(fmt::Error)
        } else {
            Ok(())
        }
    }
}

fn format_display_into_cstr<T: fmt::Display>(value: T, dst: &mut [u8; 46]) {
    dst.fill(0);
    let mut writer = FixedCStringWriter::new(dst);
    let _ = write!(writer, "{value}");
}

fn parse_transport_ports(protocol: u8, l4_payload: &[u8], info: &mut WakeupPacketInfo) {
    let min_len = match protocol {
        IPPROTO_TCP => TCP_MIN_HEADER_LEN,
        IPPROTO_UDP => UDP_HEADER_LEN,
        _ => return,
    };

    if l4_payload.len() < min_len {
        return;
    }

    info.src_port = i32::from(u16::from_be_bytes([l4_payload[0], l4_payload[1]]));
    info.dst_port = i32::from(u16::from_be_bytes([l4_payload[2], l4_payload[3]]));
}

/// Parses an L3 IPv4 or IPv6 packet payload and optional TCP/UDP ports.
pub fn parse_wakeup_ip_packet(ethertype: u16, payload: &[u8]) -> WakeupPacketInfo {
    let mut info = WakeupPacketInfo::default();

    match ethertype {
        ETH_P_IP => {
            if payload.len() < IPV4_MIN_HEADER_LEN {
                return info;
            }

            let ihl = usize::from(payload[0] & 0x0F);
            let hdr_len = ihl * 4;
            if ihl < 5 || hdr_len > payload.len() {
                return info;
            }

            let protocol = payload[9];
            let src_octets = [payload[12], payload[13], payload[14], payload[15]];
            let dst_octets = [payload[16], payload[17], payload[18], payload[19]];

            info.valid = 1;
            info.family = AF_INET;
            info.ip_next_header = i32::from(protocol);
            info.src_ip_bytes[..4].copy_from_slice(&src_octets);
            info.dst_ip_bytes[..4].copy_from_slice(&dst_octets);

            format_display_into_cstr(Ipv4Addr::from(src_octets), &mut info.src_ip_str);
            format_display_into_cstr(Ipv4Addr::from(dst_octets), &mut info.dst_ip_str);

            parse_transport_ports(protocol, &payload[hdr_len..], &mut info);
            info
        }
        ETH_P_IPV6 => {
            if payload.len() < IPV6_HEADER_LEN {
                return info;
            }

            let next_hdr = payload[6];
            let mut src_octets = [0u8; 16];
            let mut dst_octets = [0u8; 16];
            src_octets.copy_from_slice(&payload[8..24]);
            dst_octets.copy_from_slice(&payload[24..40]);

            info.valid = 1;
            info.family = AF_INET6;
            info.ip_next_header = i32::from(next_hdr);
            info.src_ip_bytes = src_octets;
            info.dst_ip_bytes = dst_octets;

            format_display_into_cstr(Ipv6Addr::from(src_octets), &mut info.src_ip_str);
            format_display_into_cstr(Ipv6Addr::from(dst_octets), &mut info.dst_ip_str);

            if next_hdr == IPPROTO_TCP || next_hdr == IPPROTO_UDP {
                parse_transport_ports(next_hdr, &payload[IPV6_HEADER_LEN..], &mut info);
            }
            info
        }
        _ => info,
    }
}

/// C FFI entry point for parsing a wakeup IP packet into `out`.
///
/// # Safety
/// - `out` must be null or a valid, writable pointer to `WakeupPacketInfo`.
/// - When `payload` is non-null and `payload_len > 0`, `payload` must be readable for `payload_len` bytes.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_parse_wakeup_ip_packet(
    ethertype: i32,
    payload: *const u8,
    payload_len: usize,
    out: *mut WakeupPacketInfo,
) -> bool {
    if out.is_null() {
        return false;
    }

    if payload.is_null() || payload_len == 0 || ethertype < 0 || ethertype > i32::from(u16::MAX) {
        unsafe {
            out.write(WakeupPacketInfo::default());
        }
        return false;
    }

    let bytes = unsafe { std::slice::from_raw_parts(payload, payload_len) };
    let info = parse_wakeup_ip_packet(ethertype as u16, bytes);
    let is_valid = info.valid != 0;

    unsafe {
        out.write(info);
    }
    is_valid
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CStr;

    fn cstr_from_buf(buf: &[u8; 46]) -> &str {
        let nul_pos = buf
            .iter()
            .position(|&b| b == 0)
            .expect("buffer must be NUL-terminated");
        CStr::from_bytes_with_nul(&buf[..=nul_pos])
            .expect("valid C string")
            .to_str()
            .expect("valid UTF-8")
    }

    fn build_ipv4_header(ihl: u8, protocol: u8, src: [u8; 4], dst: [u8; 4]) -> Vec<u8> {
        let mut hdr = vec![0u8; 20];
        hdr[0] = (4 << 4) | (ihl & 0x0F);
        hdr[9] = protocol;
        hdr[12..16].copy_from_slice(&src);
        hdr[16..20].copy_from_slice(&dst);
        hdr
    }

    fn build_ipv6_header(next_hdr: u8, src: [u8; 16], dst: [u8; 16]) -> Vec<u8> {
        let mut hdr = vec![0u8; 40];
        hdr[0] = 0x60;
        hdr[6] = next_hdr;
        hdr[8..24].copy_from_slice(&src);
        hdr[24..40].copy_from_slice(&dst);
        hdr
    }

    fn build_tcp_header(src_port: u16, dst_port: u16) -> [u8; 20] {
        let mut tcp = [0u8; 20];
        tcp[0..2].copy_from_slice(&src_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        tcp
    }

    fn build_udp_header(src_port: u16, dst_port: u16) -> [u8; 8] {
        let mut udp = [0u8; 8];
        udp[0..2].copy_from_slice(&src_port.to_be_bytes());
        udp[2..4].copy_from_slice(&dst_port.to_be_bytes());
        udp
    }

    #[test]
    fn test_ipv4_tcp() {
        let mut pkt = build_ipv4_header(5, IPPROTO_TCP, [192, 168, 1, 10], [8, 8, 8, 8]);
        pkt.extend_from_slice(&build_tcp_header(54321, 443));

        let info = parse_wakeup_ip_packet(ETH_P_IP, &pkt);
        assert_eq!(info.valid, 1);
        assert_eq!(info.family, AF_INET);
        assert_eq!(info.ip_next_header, i32::from(IPPROTO_TCP));
        assert_eq!(info.src_port, 54321);
        assert_eq!(info.dst_port, 443);
        assert_eq!(&info.src_ip_bytes[..4], &[192, 168, 1, 10]);
        assert_eq!(&info.dst_ip_bytes[..4], &[8, 8, 8, 8]);
        assert_eq!(cstr_from_buf(&info.src_ip_str), "192.168.1.10");
        assert_eq!(cstr_from_buf(&info.dst_ip_str), "8.8.8.8");
    }

    #[test]
    fn test_ipv4_udp() {
        let mut pkt = build_ipv4_header(5, IPPROTO_UDP, [10, 0, 0, 2], [1, 1, 1, 1]);
        pkt.extend_from_slice(&build_udp_header(53000, 53));

        let info = parse_wakeup_ip_packet(ETH_P_IP, &pkt);
        assert_eq!(info.valid, 1);
        assert_eq!(info.family, AF_INET);
        assert_eq!(info.ip_next_header, i32::from(IPPROTO_UDP));
        assert_eq!(info.src_port, 53000);
        assert_eq!(info.dst_port, 53);
        assert_eq!(cstr_from_buf(&info.src_ip_str), "10.0.0.2");
        assert_eq!(cstr_from_buf(&info.dst_ip_str), "1.1.1.1");
    }

    #[test]
    fn test_ipv4_with_ip_options_ihl6() {
        let mut pkt = build_ipv4_header(6, IPPROTO_TCP, [172, 16, 0, 5], [172, 16, 0, 1]);
        pkt.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        pkt.extend_from_slice(&build_tcp_header(12345, 8080));

        let info = parse_wakeup_ip_packet(ETH_P_IP, &pkt);
        assert_eq!(info.valid, 1);
        assert_eq!(info.family, AF_INET);
        assert_eq!(info.ip_next_header, i32::from(IPPROTO_TCP));
        assert_eq!(info.src_port, 12345);
        assert_eq!(info.dst_port, 8080);
        assert_eq!(cstr_from_buf(&info.src_ip_str), "172.16.0.5");
        assert_eq!(cstr_from_buf(&info.dst_ip_str), "172.16.0.1");
    }

    #[test]
    fn test_ipv4_malformed_ihl3_rejected_safely() {
        let mut pkt = build_ipv4_header(3, IPPROTO_TCP, [192, 0, 2, 1], [198, 51, 100, 2]);
        pkt.extend_from_slice(&build_tcp_header(1111, 2222));

        let info = parse_wakeup_ip_packet(ETH_P_IP, &pkt);
        assert_eq!(info.valid, 0);
        assert_eq!(info.family, 0);
        assert_eq!(info.ip_next_header, -1);
        assert_eq!(info.src_port, -1);
        assert_eq!(info.dst_port, -1);
    }

    #[test]
    fn test_ipv4_ihl_past_payload_rejected() {
        let mut pkt = build_ipv4_header(10, IPPROTO_UDP, [10, 1, 2, 3], [10, 4, 5, 6]);
        pkt.extend_from_slice(&build_udp_header(1000, 2000));

        let info = parse_wakeup_ip_packet(ETH_P_IP, &pkt);
        assert_eq!(info.valid, 0);
        assert_eq!(info.ip_next_header, -1);
        assert_eq!(info.src_port, -1);
        assert_eq!(info.dst_port, -1);
    }

    #[test]
    fn test_truncated_ipv4_and_tcp() {
        let short_ipv4 = [0x45u8; 19];
        let info = parse_wakeup_ip_packet(ETH_P_IP, &short_ipv4);
        assert_eq!(info.valid, 0);

        let mut trunc_tcp = build_ipv4_header(5, IPPROTO_TCP, [192, 168, 0, 1], [192, 168, 0, 2]);
        trunc_tcp.extend_from_slice(&[0u8; 19]);
        let info = parse_wakeup_ip_packet(ETH_P_IP, &trunc_tcp);
        assert_eq!(info.valid, 1);
        assert_eq!(info.src_port, -1);
        assert_eq!(info.dst_port, -1);

        let mut trunc_udp = build_ipv4_header(5, IPPROTO_UDP, [192, 168, 0, 1], [192, 168, 0, 2]);
        trunc_udp.extend_from_slice(&[0u8; 7]);
        let info = parse_wakeup_ip_packet(ETH_P_IP, &trunc_udp);
        assert_eq!(info.valid, 1);
        assert_eq!(info.src_port, -1);
        assert_eq!(info.dst_port, -1);
    }

    #[test]
    fn test_ipv6_tcp() {
        let src: [u8; 16] = [
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01,
        ];
        let dst: [u8; 16] = [
            0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x02,
        ];
        let mut pkt = build_ipv6_header(IPPROTO_TCP, src, dst);
        pkt.extend_from_slice(&build_tcp_header(40000, 443));

        let info = parse_wakeup_ip_packet(ETH_P_IPV6, &pkt);
        assert_eq!(info.valid, 1);
        assert_eq!(info.family, AF_INET6);
        assert_eq!(info.ip_next_header, i32::from(IPPROTO_TCP));
        assert_eq!(info.src_port, 40000);
        assert_eq!(info.dst_port, 443);
        assert_eq!(cstr_from_buf(&info.src_ip_str), "2001:db8::1");
        assert_eq!(cstr_from_buf(&info.dst_ip_str), "fe80::2");
    }

    #[test]
    fn test_ipv6_udp() {
        let src: [u8; 16] = [
            0x26, 0x06, 0x47, 0x00, 0x47, 0x00, 0, 0, 0, 0, 0, 0, 0, 0, 0x11, 0x11,
        ];
        let dst: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let mut pkt = build_ipv6_header(IPPROTO_UDP, src, dst);
        pkt.extend_from_slice(&build_udp_header(5353, 5353));

        let info = parse_wakeup_ip_packet(ETH_P_IPV6, &pkt);
        assert_eq!(info.valid, 1);
        assert_eq!(info.family, AF_INET6);
        assert_eq!(info.src_port, 5353);
        assert_eq!(info.dst_port, 5353);
        assert_eq!(cstr_from_buf(&info.src_ip_str), "2606:4700:4700::1111");
        assert_eq!(cstr_from_buf(&info.dst_ip_str), "::1");
    }

    #[test]
    fn test_unknown_ethertype_and_ffi() {
        let arp_payload = [0u8; 28];
        let info = parse_wakeup_ip_packet(0x0806, &arp_payload);
        assert_eq!(info.valid, 0);

        let mut pkt = build_ipv4_header(5, IPPROTO_UDP, [127, 0, 0, 1], [127, 0, 0, 1]);
        pkt.extend_from_slice(&build_udp_header(8000, 9000));
        assert!(!unsafe {
            netd_rs_parse_wakeup_ip_packet(
                i32::from(ETH_P_IP),
                pkt.as_ptr(),
                pkt.len(),
                std::ptr::null_mut(),
            )
        });

        let mut out = WakeupPacketInfo::default();
        let ok = unsafe {
            netd_rs_parse_wakeup_ip_packet(
                i32::from(ETH_P_IP),
                pkt.as_ptr(),
                pkt.len(),
                &mut out as *mut WakeupPacketInfo,
            )
        };
        assert!(ok);
        assert_eq!(out.valid, 1);
        assert_eq!(out.src_port, 8000);
        assert_eq!(out.dst_port, 9000);
        assert_eq!(cstr_from_buf(&out.src_ip_str), "127.0.0.1");

        let bad = unsafe {
            netd_rs_parse_wakeup_ip_packet(-1, pkt.as_ptr(), pkt.len(), &mut out as *mut _)
        };
        assert!(!bad);
        assert_eq!(out.valid, 0);
    }
}
