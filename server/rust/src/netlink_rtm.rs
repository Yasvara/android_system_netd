//! Zero-dependency, memory-safe Linux Netlink RTM (`rtmsg` / `rtattr`) parsers
//! and C FFI entry points for `netd`.

/// Size of Linux `struct nlmsghdr` in bytes.
pub const NLMSG_HDRLEN: usize = 16;
/// Netlink message alignment boundary in bytes.
pub const NLMSG_ALIGNTO: usize = 4;
/// Size of Linux `struct rtattr` header in bytes (`rta_len` + `rta_type`).
pub const RTA_HDRLEN: usize = 4;
/// Netlink routing attribute alignment boundary in bytes.
pub const RTA_ALIGNTO: usize = 4;
/// Size of Linux `struct rtmsg` in bytes.
pub const RTMSG_LEN: usize = 12;

/// Linux `rtattr` type constants (`<linux/rtnetlink.h>`).
pub const RTA_DST: u16 = 1;
pub const RTA_OIF: u16 = 4;
pub const RTA_GATEWAY: u16 = 5;
pub const RTA_PRIORITY: u16 = 6;
pub const RTA_TABLE: u16 = 15;

/// Safety cap (64 KiB) when `max_bytes == 0` in FFI calls.
pub const MAX_NLMSG_FFI_BYTES: usize = 65_536;

/// Aligns `n` up to `NLMSG_ALIGNTO` using saturating arithmetic (zero overflow UB).
#[inline]
pub const fn nlmsg_align(n: usize) -> usize {
    n.saturating_add(NLMSG_ALIGNTO - 1) & !(NLMSG_ALIGNTO - 1)
}

/// Aligns `n` up to `RTA_ALIGNTO` using saturating arithmetic (zero overflow UB).
#[inline]
pub const fn rta_align(n: usize) -> usize {
    n.saturating_add(RTA_ALIGNTO - 1) & !(RTA_ALIGNTO - 1)
}

/// Parsed representation of a Netlink `RTM_*ROUTE` message (`rtmsg` + key `rtattr`s).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ParsedRtmRoute {
    pub family: u8,
    pub dst_len: u8,
    pub src_len: u8,
    pub table_u8: u8,
    pub protocol: u8,
    pub scope: u8,
    pub rtm_type: u8,
    pub flags_ok: u8,
    pub table_id: u32,
    pub oif: u32,
    pub priority: u32,
    pub has_dst: u8,
    pub has_gw: u8,
    pub dst_addr: [u8; 16],
    pub gw_addr: [u8; 16],
}

/// Extracts a `u32` routing attribute from a Netlink `rtmsg` byte slice.
pub fn get_rtm_u32_attr_from_slice(nlmsg_bytes: &[u8], attribute: u16) -> u32 {
    if nlmsg_bytes.len() < NLMSG_HDRLEN {
        return 0;
    }

    let nlmsg_len = u32::from_ne_bytes([
        nlmsg_bytes[0],
        nlmsg_bytes[1],
        nlmsg_bytes[2],
        nlmsg_bytes[3],
    ]) as usize;

    let rta_start = NLMSG_HDRLEN + RTMSG_LEN;
    if nlmsg_len < rta_start || nlmsg_len > nlmsg_bytes.len() {
        return 0;
    }

    let mut offset = rta_start;
    while offset < nlmsg_len {
        let remaining = nlmsg_len - offset;
        if remaining < RTA_HDRLEN {
            break;
        }

        let rta_len =
            u16::from_ne_bytes([nlmsg_bytes[offset], nlmsg_bytes[offset + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([nlmsg_bytes[offset + 2], nlmsg_bytes[offset + 3]]);

        if rta_len < RTA_HDRLEN || rta_len > remaining {
            break;
        }

        if rta_type == attribute && rta_len >= RTA_HDRLEN + 4 {
            return u32::from_ne_bytes([
                nlmsg_bytes[offset + 4],
                nlmsg_bytes[offset + 5],
                nlmsg_bytes[offset + 6],
                nlmsg_bytes[offset + 7],
            ]);
        }

        let step = rta_align(rta_len);
        if step == 0 || step < rta_len {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }

    0
}

/// Parses a Netlink `rtmsg` route message and extracts standard routing attributes.
pub fn parse_rtm_route(nlmsg_bytes: &[u8]) -> Option<ParsedRtmRoute> {
    if nlmsg_bytes.len() < NLMSG_HDRLEN {
        return None;
    }

    let nlmsg_len = u32::from_ne_bytes([
        nlmsg_bytes[0],
        nlmsg_bytes[1],
        nlmsg_bytes[2],
        nlmsg_bytes[3],
    ]) as usize;

    let rta_start = NLMSG_HDRLEN + RTMSG_LEN;
    if nlmsg_len < rta_start || nlmsg_len > nlmsg_bytes.len() {
        return None;
    }

    let rtmsg = &nlmsg_bytes[NLMSG_HDRLEN..rta_start];
    let table_u8 = rtmsg[4];

    let mut parsed = ParsedRtmRoute {
        family: rtmsg[0],
        dst_len: rtmsg[1],
        src_len: rtmsg[2],
        table_u8,
        protocol: rtmsg[5],
        scope: rtmsg[6],
        rtm_type: rtmsg[7],
        flags_ok: 1,
        table_id: u32::from(table_u8),
        oif: 0,
        priority: 0,
        has_dst: 0,
        has_gw: 0,
        dst_addr: [0u8; 16],
        gw_addr: [0u8; 16],
    };

    let mut offset = rta_start;
    while offset < nlmsg_len {
        let remaining = nlmsg_len - offset;
        if remaining < RTA_HDRLEN {
            break;
        }

        let rta_len =
            u16::from_ne_bytes([nlmsg_bytes[offset], nlmsg_bytes[offset + 1]]) as usize;
        let rta_type = u16::from_ne_bytes([nlmsg_bytes[offset + 2], nlmsg_bytes[offset + 3]]);

        if rta_len < RTA_HDRLEN || rta_len > remaining {
            break;
        }

        let payload = &nlmsg_bytes[offset + RTA_HDRLEN..offset + rta_len];
        match rta_type {
            RTA_DST => {
                if payload.len() == 4 || payload.len() == 16 {
                    parsed.dst_addr = [0u8; 16];
                    parsed.dst_addr[..payload.len()].copy_from_slice(payload);
                    parsed.has_dst = 1;
                }
            }
            RTA_OIF => {
                if payload.len() >= 4 {
                    parsed.oif =
                        u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                }
            }
            RTA_GATEWAY => {
                if payload.len() == 4 || payload.len() == 16 {
                    parsed.gw_addr = [0u8; 16];
                    parsed.gw_addr[..payload.len()].copy_from_slice(payload);
                    parsed.has_gw = 1;
                }
            }
            RTA_PRIORITY => {
                if payload.len() >= 4 {
                    parsed.priority =
                        u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                }
            }
            RTA_TABLE => {
                if payload.len() >= 4 {
                    parsed.table_id =
                        u32::from_ne_bytes([payload[0], payload[1], payload[2], payload[3]]);
                }
            }
            _ => {}
        }

        let step = rta_align(rta_len);
        if step == 0 || step < rta_len {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }

    Some(parsed)
}

/// Walks a multi-message Netlink buffer and counts valid `nlmsghdr` frames.
pub fn count_valid_nlmsgs(buf: &[u8]) -> usize {
    let mut offset = 0usize;
    let mut count = 0usize;

    while offset < buf.len() {
        let remaining = buf.len() - offset;
        if remaining < NLMSG_HDRLEN {
            break;
        }

        let nlmsg_len = u32::from_ne_bytes([
            buf[offset],
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
        ]) as usize;

        if nlmsg_len < NLMSG_HDRLEN || nlmsg_len > remaining {
            break;
        }

        count += 1;

        let step = nlmsg_align(nlmsg_len);
        if step == 0 || step < nlmsg_len {
            break;
        }
        offset = match offset.checked_add(step) {
            Some(next) => next,
            None => break,
        };
    }

    count
}

/// FFI wrapper around [`get_rtm_u32_attr_from_slice`].
///
/// # Safety
/// - When `max_bytes > 0`, `nlh` must be valid for reads of `max_bytes` bytes (or null).
/// - When `max_bytes == 0`, `nlh` must be valid for at least `min(nlmsg_len, 65536)` bytes.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_get_rtm_u32_attr(
    nlh: *const u8,
    max_bytes: usize,
    attribute: i32,
) -> u32 {
    if nlh.is_null() || attribute < 0 || attribute > u16::MAX as i32 {
        return 0;
    }

    let slice_len = if max_bytes == 0 {
        let len_bytes = unsafe { std::slice::from_raw_parts(nlh, 4) };
        let declared =
            u32::from_ne_bytes([len_bytes[0], len_bytes[1], len_bytes[2], len_bytes[3]]) as usize;
        declared.min(MAX_NLMSG_FFI_BYTES)
    } else {
        max_bytes
    };

    if slice_len < NLMSG_HDRLEN + RTMSG_LEN {
        return 0;
    }

    let slice = unsafe { std::slice::from_raw_parts(nlh, slice_len) };
    get_rtm_u32_attr_from_slice(slice, attribute as u16)
}

/// FFI wrapper around [`parse_rtm_route`].
///
/// # Safety
/// - `nlh` must be valid for reads of `len` bytes (or null).
/// - `out` must be a properly aligned, writable pointer to `ParsedRtmRoute` (or null).
#[no_mangle]
pub unsafe extern "C" fn netd_rs_parse_rtm_route(
    nlh: *const u8,
    len: usize,
    out: *mut ParsedRtmRoute,
) -> bool {
    if nlh.is_null() || out.is_null() || len < NLMSG_HDRLEN + RTMSG_LEN {
        return false;
    }

    let slice = unsafe { std::slice::from_raw_parts(nlh, len) };
    match parse_rtm_route(slice) {
        Some(parsed) => {
            unsafe {
                out.write(parsed);
            }
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn push_rta(buf: &mut Vec<u8>, rta_type: u16, payload: &[u8]) {
        let rta_len = (RTA_HDRLEN + payload.len()) as u16;
        buf.extend_from_slice(&rta_len.to_ne_bytes());
        buf.extend_from_slice(&rta_type.to_ne_bytes());
        buf.extend_from_slice(payload);
        let pad = rta_align(rta_len as usize) - (rta_len as usize);
        buf.resize(buf.len() + pad, 0);
    }

    fn build_rtm_msg(rtmsg_hdr: [u8; RTMSG_LEN], attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut buf = vec![0u8; NLMSG_HDRLEN];
        buf.extend_from_slice(&rtmsg_hdr);
        for &(rta_type, payload) in attrs {
            push_rta(&mut buf, rta_type, payload);
        }
        let total_len = buf.len() as u32;
        buf[0..4].copy_from_slice(&total_len.to_ne_bytes());
        buf
    }

    #[test]
    fn test_valid_rta_table_oif_priority() {
        let table: u32 = 1042;
        let oif: u32 = 7;
        let prio: u32 = 100;
        let msg = build_rtm_msg(
            [0u8; RTMSG_LEN],
            &[
                (RTA_TABLE, &table.to_ne_bytes()),
                (RTA_OIF, &oif.to_ne_bytes()),
                (RTA_PRIORITY, &prio.to_ne_bytes()),
            ],
        );

        assert_eq!(get_rtm_u32_attr_from_slice(&msg, RTA_TABLE), 1042);
        assert_eq!(get_rtm_u32_attr_from_slice(&msg, RTA_OIF), 7);
        assert_eq!(get_rtm_u32_attr_from_slice(&msg, RTA_PRIORITY), 100);
        assert_eq!(get_rtm_u32_attr_from_slice(&msg, RTA_GATEWAY), 0);
    }

    #[test]
    fn test_truncated_nlmsg_len() {
        assert_eq!(get_rtm_u32_attr_from_slice(&[0u8; 8], RTA_TABLE), 0);
        assert!(parse_rtm_route(&[0u8; 8]).is_none());

        let mut short_decl = vec![0u8; NLMSG_HDRLEN + RTMSG_LEN];
        short_decl[0..4].copy_from_slice(&(20u32).to_ne_bytes());
        assert_eq!(get_rtm_u32_attr_from_slice(&short_decl, RTA_TABLE), 0);
        assert!(parse_rtm_route(&short_decl).is_none());

        let mut over_decl = vec![0u8; NLMSG_HDRLEN + RTMSG_LEN];
        over_decl[0..4].copy_from_slice(&(128u32).to_ne_bytes());
        assert_eq!(get_rtm_u32_attr_from_slice(&over_decl, RTA_TABLE), 0);
        assert!(parse_rtm_route(&over_decl).is_none());
    }

    #[test]
    fn test_malformed_rta_len_less_than_4() {
        for bad_len in [0u16, 1u16, 3u16] {
            let mut msg = vec![0u8; NLMSG_HDRLEN + RTMSG_LEN];
            msg.extend_from_slice(&bad_len.to_ne_bytes());
            msg.extend_from_slice(&RTA_TABLE.to_ne_bytes());
            msg.extend_from_slice(&999u32.to_ne_bytes());
            let total_len = msg.len() as u32;
            msg[0..4].copy_from_slice(&total_len.to_ne_bytes());

            assert_eq!(get_rtm_u32_attr_from_slice(&msg, RTA_TABLE), 0);
        }
    }

    #[test]
    fn test_truncated_u32_payload_rta_len_5() {
        let mut msg = vec![0u8; NLMSG_HDRLEN + RTMSG_LEN];
        msg.extend_from_slice(&5u16.to_ne_bytes());
        msg.extend_from_slice(&RTA_TABLE.to_ne_bytes());
        msg.push(0xAB);
        msg.extend_from_slice(&[0u8; 3]);
        let total_len = msg.len() as u32;
        msg[0..4].copy_from_slice(&total_len.to_ne_bytes());

        assert_eq!(get_rtm_u32_attr_from_slice(&msg, RTA_TABLE), 0);
    }

    #[test]
    fn test_unaligned_padded_attributes() {
        let oif: u32 = 42;
        let msg = build_rtm_msg(
            [0u8; RTMSG_LEN],
            &[
                (99, &[0x7F]),
                (100, &[0x11, 0x22]),
                (RTA_OIF, &oif.to_ne_bytes()),
            ],
        );

        assert_eq!(get_rtm_u32_attr_from_slice(&msg, RTA_OIF), 42);
    }

    #[test]
    fn test_parse_rtm_route_ipv4_and_ipv6() {
        let mut rtmsg_v4 = [0u8; RTMSG_LEN];
        rtmsg_v4[0] = 2;
        rtmsg_v4[1] = 24;
        rtmsg_v4[2] = 0;
        rtmsg_v4[4] = 254;
        rtmsg_v4[5] = 4;
        rtmsg_v4[6] = 0;
        rtmsg_v4[7] = 1;

        let dst_v4 = [192u8, 168, 1, 0];
        let gw_v4 = [192u8, 168, 1, 1];
        let msg_v4 = build_rtm_msg(
            rtmsg_v4,
            &[
                (RTA_DST, &dst_v4),
                (RTA_GATEWAY, &gw_v4),
                (RTA_OIF, &12u32.to_ne_bytes()),
                (RTA_PRIORITY, &50u32.to_ne_bytes()),
                (RTA_TABLE, &1024u32.to_ne_bytes()),
            ],
        );

        let parsed_v4 = parse_rtm_route(&msg_v4).expect("valid IPv4 route");
        assert_eq!(parsed_v4.family, 2);
        assert_eq!(parsed_v4.dst_len, 24);
        assert_eq!(parsed_v4.table_u8, 254);
        assert_eq!(parsed_v4.protocol, 4);
        assert_eq!(parsed_v4.scope, 0);
        assert_eq!(parsed_v4.rtm_type, 1);
        assert_eq!(parsed_v4.flags_ok, 1);
        assert_eq!(parsed_v4.table_id, 1024);
        assert_eq!(parsed_v4.oif, 12);
        assert_eq!(parsed_v4.priority, 50);
        assert_eq!(parsed_v4.has_dst, 1);
        assert_eq!(parsed_v4.has_gw, 1);
        assert_eq!(&parsed_v4.dst_addr[..4], &dst_v4);
        assert_eq!(&parsed_v4.dst_addr[4..], &[0u8; 12]);
        assert_eq!(&parsed_v4.gw_addr[..4], &gw_v4);

        let mut rtmsg_v6 = [0u8; RTMSG_LEN];
        rtmsg_v6[0] = 10;
        rtmsg_v6[1] = 64;
        rtmsg_v6[4] = 254;

        let dst_v6 = [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let gw_v6 = [0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
        let msg_v6 = build_rtm_msg(
            rtmsg_v6,
            &[
                (RTA_DST, &dst_v6),
                (RTA_GATEWAY, &gw_v6),
                (RTA_OIF, &3u32.to_ne_bytes()),
            ],
        );

        let parsed_v6 = parse_rtm_route(&msg_v6).expect("valid IPv6 route");
        assert_eq!(parsed_v6.family, 10);
        assert_eq!(parsed_v6.dst_len, 64);
        assert_eq!(parsed_v6.table_id, 254);
        assert_eq!(parsed_v6.oif, 3);
        assert_eq!(parsed_v6.has_dst, 1);
        assert_eq!(parsed_v6.has_gw, 1);
        assert_eq!(parsed_v6.dst_addr, dst_v6);
        assert_eq!(parsed_v6.gw_addr, gw_v6);
    }

    #[test]
    fn test_count_valid_nlmsgs() {
        assert_eq!(count_valid_nlmsgs(&[]), 0);
        assert_eq!(count_valid_nlmsgs(&[0u8; 12]), 0);

        let mut buf = Vec::new();

        let mut m1 = vec![0u8; 20];
        m1[0..4].copy_from_slice(&18u32.to_ne_bytes());
        buf.extend_from_slice(&m1);

        let mut m2 = vec![0u8; 16];
        m2[0..4].copy_from_slice(&16u32.to_ne_bytes());
        buf.extend_from_slice(&m2);

        let mut m3 = vec![0u8; 28];
        m3[0..4].copy_from_slice(&28u32.to_ne_bytes());
        buf.extend_from_slice(&m3);

        assert_eq!(count_valid_nlmsgs(&buf), 3);

        buf.extend_from_slice(&[0u8; 10]);
        assert_eq!(count_valid_nlmsgs(&buf), 3);
    }

    #[test]
    fn test_ffi_entry_points_and_alignment_saturation() {
        assert_eq!(nlmsg_align(usize::MAX), usize::MAX & !(NLMSG_ALIGNTO - 1));
        assert_eq!(rta_align(usize::MAX), usize::MAX & !(RTA_ALIGNTO - 1));

        let msg = build_rtm_msg(
            [2, 32, 0, 0, 254, 4, 0, 1, 0, 0, 0, 0],
            &[(RTA_TABLE, &777u32.to_ne_bytes())],
        );

        unsafe {
            assert_eq!(netd_rs_get_rtm_u32_attr(std::ptr::null(), 64, RTA_TABLE as i32), 0);
            assert_eq!(netd_rs_get_rtm_u32_attr(msg.as_ptr(), msg.len(), -1), 0);
            assert_eq!(netd_rs_get_rtm_u32_attr(msg.as_ptr(), msg.len(), 70_000), 0);
            assert_eq!(netd_rs_get_rtm_u32_attr(msg.as_ptr(), 0, RTA_TABLE as i32), 777);
            assert_eq!(
                netd_rs_get_rtm_u32_attr(msg.as_ptr(), msg.len(), RTA_TABLE as i32),
                777
            );

            let mut out = ParsedRtmRoute::default();
            assert!(!netd_rs_parse_rtm_route(std::ptr::null(), msg.len(), &mut out));
            assert!(!netd_rs_parse_rtm_route(msg.as_ptr(), msg.len(), std::ptr::null_mut()));
            assert!(netd_rs_parse_rtm_route(msg.as_ptr(), msg.len(), &mut out));
            assert_eq!(out.table_id, 777);
            assert_eq!(out.family, 2);
            assert_eq!(out.dst_len, 32);
        }
    }
}
