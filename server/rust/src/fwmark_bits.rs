//! Zero-dependency `Fwmark` bitfield codec and bounds-safe Linux `tcp_info` extractor
//! for Android `netd`.

use std::slice;

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FwmarkFields {
    pub net_id: u16,
    pub explicitly_selected: u8,
    pub protected_from_vpn: u8,
    pub permission: u8,
    pub uid_billing_done: u8,
    pub _pad: u16,
}

#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct TcpInfoSummary {
    pub state: u8,
    pub _pad: [u8; 3],
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub segs_out: u32,
    pub lost: u32,
    pub retrans: u32,
    pub total_retrans: u32,
}

const TCPI_OFF_STATE: usize = 0;
const TCPI_OFF_LOST: usize = 32;
const TCPI_OFF_RETRANS: usize = 36;
const TCPI_OFF_RTT: usize = 68;
const TCPI_OFF_RTTVAR: usize = 72;
const TCPI_OFF_TOTAL_RETRANS: usize = 100;
const TCPI_OFF_SEGS_OUT: usize = 136;

#[inline]
pub fn fwmark_decode(raw: u32) -> FwmarkFields {
    FwmarkFields {
        net_id: (raw & 0xFFFF) as u16,
        explicitly_selected: ((raw >> 16) & 0x1) as u8,
        protected_from_vpn: ((raw >> 17) & 0x1) as u8,
        permission: ((raw >> 18) & 0x3) as u8,
        uid_billing_done: ((raw >> 20) & 0x1) as u8,
        _pad: 0,
    }
}

#[inline]
pub fn fwmark_encode(fields: FwmarkFields) -> u32 {
    let net_id = u32::from(fields.net_id);
    let explicitly_selected = u32::from(fields.explicitly_selected != 0) << 16;
    let protected_from_vpn = u32::from(fields.protected_from_vpn != 0) << 17;
    let permission = u32::from(fields.permission & 0x3) << 18;
    let uid_billing_done = u32::from(fields.uid_billing_done != 0) << 20;
    net_id | explicitly_selected | protected_from_vpn | permission | uid_billing_done
}

#[inline]
fn read_u32_ne(raw: &[u8], offset: usize) -> u32 {
    match offset.checked_add(4) {
        Some(end) if end <= raw.len() => u32::from_ne_bytes([
            raw[offset],
            raw[offset + 1],
            raw[offset + 2],
            raw[offset + 3],
        ]),
        _ => 0,
    }
}

pub fn extract_tcp_info(raw: &[u8]) -> TcpInfoSummary {
    let state = raw.get(TCPI_OFF_STATE).copied().unwrap_or(0);
    TcpInfoSummary {
        state,
        _pad: [0; 3],
        rtt_us: read_u32_ne(raw, TCPI_OFF_RTT),
        rttvar_us: read_u32_ne(raw, TCPI_OFF_RTTVAR),
        segs_out: read_u32_ne(raw, TCPI_OFF_SEGS_OUT),
        lost: read_u32_ne(raw, TCPI_OFF_LOST),
        retrans: read_u32_ne(raw, TCPI_OFF_RETRANS),
        total_retrans: read_u32_ne(raw, TCPI_OFF_TOTAL_RETRANS),
    }
}

#[no_mangle]
pub extern "C" fn netd_rs_fwmark_decode(raw: u32) -> FwmarkFields {
    fwmark_decode(raw)
}

#[no_mangle]
pub extern "C" fn netd_rs_fwmark_encode(fields: FwmarkFields) -> u32 {
    fwmark_encode(fields)
}

/// FFI entry point for [`extract_tcp_info`].
///
/// # Safety
/// - `out` must be null or a valid, writable pointer to `TcpInfoSummary`.
/// - When `len > 0`, `raw` must be non-null and valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_extract_tcp_info(
    raw: *const u8,
    len: usize,
    out: *mut TcpInfoSummary,
) -> bool {
    if out.is_null() {
        return false;
    }
    if len == 0 {
        unsafe {
            out.write(TcpInfoSummary::default());
        }
        return true;
    }
    if raw.is_null() || len > isize::MAX as usize {
        return false;
    }
    let bytes = unsafe { slice::from_raw_parts(raw, len) };
    let summary = extract_tcp_info(bytes);
    unsafe {
        out.write(summary);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn put_u32(buf: &mut [u8], offset: usize, value: u32) {
        buf[offset..offset + 4].copy_from_slice(&value.to_ne_bytes());
    }

    #[test]
    fn fwmark_roundtrip_all_fields() {
        let cases = [
            FwmarkFields::default(),
            FwmarkFields {
                net_id: 100,
                explicitly_selected: 1,
                protected_from_vpn: 0,
                permission: 1,
                uid_billing_done: 1,
                _pad: 0,
            },
            FwmarkFields {
                net_id: 0xFFFF,
                explicitly_selected: 1,
                protected_from_vpn: 1,
                permission: 3,
                uid_billing_done: 1,
                _pad: 0,
            },
        ];

        for expected in cases {
            assert_eq!(fwmark_decode(fwmark_encode(expected)), expected);
        }
    }

    #[test]
    fn fwmark_bit_masks_and_normalization() {
        assert_eq!(
            fwmark_encode(FwmarkFields {
                net_id: 0xABCD,
                ..FwmarkFields::default()
            }),
            0x0000_ABCD
        );
        assert_eq!(
            fwmark_encode(FwmarkFields {
                explicitly_selected: 0xFF,
                ..FwmarkFields::default()
            }),
            1 << 16
        );
        assert_eq!(
            fwmark_encode(FwmarkFields {
                protected_from_vpn: 2,
                ..FwmarkFields::default()
            }),
            1 << 17
        );
        assert_eq!(
            fwmark_encode(FwmarkFields {
                permission: 0xFF,
                ..FwmarkFields::default()
            }),
            0x3 << 18
        );
        assert_eq!(
            fwmark_encode(FwmarkFields {
                uid_billing_done: 42,
                ..FwmarkFields::default()
            }),
            1 << 20
        );

        let decoded = fwmark_decode(0xFFE0_0000 | (2 << 18) | 0x0042);
        assert_eq!(decoded.net_id, 0x0042);
        assert_eq!(decoded.permission, 2);
    }

    #[test]
    fn extract_tcp_info_full_144_byte_buffer() {
        let mut buf = [0u8; 144];
        buf[TCPI_OFF_STATE] = 1;
        put_u32(&mut buf, TCPI_OFF_LOST, 7);
        put_u32(&mut buf, TCPI_OFF_RETRANS, 3);
        put_u32(&mut buf, TCPI_OFF_RTT, 24_500);
        put_u32(&mut buf, TCPI_OFF_RTTVAR, 6_250);
        put_u32(&mut buf, TCPI_OFF_TOTAL_RETRANS, 19);
        put_u32(&mut buf, TCPI_OFF_SEGS_OUT, 1_024);

        let summary = extract_tcp_info(&buf);
        assert_eq!(summary.state, 1);
        assert_eq!(summary.rtt_us, 24_500);
        assert_eq!(summary.rttvar_us, 6_250);
        assert_eq!(summary.segs_out, 1_024);
        assert_eq!(summary.lost, 7);
        assert_eq!(summary.retrans, 3);
        assert_eq!(summary.total_retrans, 19);
    }

    #[test]
    fn extract_tcp_info_truncated_72_byte_exact_rtt_boundary() {
        let mut buf = [0u8; 72];
        buf[TCPI_OFF_STATE] = 4;
        put_u32(&mut buf, TCPI_OFF_LOST, 2);
        put_u32(&mut buf, TCPI_OFF_RETRANS, 1);
        put_u32(&mut buf, TCPI_OFF_RTT, 15_000);

        let summary = extract_tcp_info(&buf);
        assert_eq!(summary.state, 4);
        assert_eq!(summary.rtt_us, 15_000);
        assert_eq!(summary.rttvar_us, 0);
        assert_eq!(summary.segs_out, 0);
    }

    #[test]
    fn extract_tcp_info_truncated_71_byte_omits_partial_rtt() {
        let mut buf = [0u8; 71];
        buf[TCPI_OFF_STATE] = 1;
        put_u32(&mut buf, TCPI_OFF_LOST, 5);
        buf[68] = 0xFF;
        buf[69] = 0xFF;
        buf[70] = 0xFF;

        let summary = extract_tcp_info(&buf);
        assert_eq!(summary.lost, 5);
        assert_eq!(summary.rtt_us, 0);
    }

    #[test]
    fn extract_tcp_info_empty_buffer() {
        assert_eq!(extract_tcp_info(&[]), TcpInfoSummary::default());
    }

    #[test]
    fn ffi_entrypoints_and_null_safety() {
        let fields = FwmarkFields {
            net_id: 512,
            explicitly_selected: 1,
            protected_from_vpn: 1,
            permission: 2,
            uid_billing_done: 1,
            _pad: 0,
        };
        assert_eq!(netd_rs_fwmark_decode(netd_rs_fwmark_encode(fields)), fields);

        let mut buf = [0u8; 144];
        buf[TCPI_OFF_STATE] = 1;
        put_u32(&mut buf, TCPI_OFF_RTT, 9_000);
        put_u32(&mut buf, TCPI_OFF_SEGS_OUT, 88);

        let mut out = TcpInfoSummary::default();
        assert!(!unsafe { netd_rs_extract_tcp_info(buf.as_ptr(), buf.len(), std::ptr::null_mut()) });
        assert!(!unsafe { netd_rs_extract_tcp_info(std::ptr::null(), 16, &mut out) });
        assert!(unsafe { netd_rs_extract_tcp_info(std::ptr::null(), 0, &mut out) });
        assert_eq!(out, TcpInfoSummary::default());

        assert!(unsafe { netd_rs_extract_tcp_info(buf.as_ptr(), buf.len(), &mut out) });
        assert_eq!(out.rtt_us, 9_000);
        assert_eq!(out.segs_out, 88);
    }
}
