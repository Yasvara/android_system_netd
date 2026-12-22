//! Zero-dependency UID range lookup, overlap detection, and string parsing
//! matching AOSP `netd` `UidRanges` / `UidRangeParcel` ABI and semantics.

use core::ffi::c_char;
use std::ffi::CStr;

/// Invalid UID sentinel in AOSP (`static_cast<uid_t>(-1)`).
pub const INVALID_UID: u32 = u32::MAX;

/// Inclusive `[start, stop]` UID range.
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct UidRange {
    pub start: i32,
    pub stop: i32,
}

impl UidRange {
    #[inline]
    pub const fn new(start: i32, stop: i32) -> Self {
        Self { start, stop }
    }

    #[inline]
    pub const fn overlaps(self, other: Self) -> bool {
        self.stop >= other.start && self.start <= other.stop
    }
}

/// Returns `true` if `uid` falls within any range in `sorted_ranges`.
pub fn has_uid(sorted_ranges: &[UidRange], uid: u32) -> bool {
    if uid > i32::MAX as u32 {
        return false;
    }
    let target = uid as i32;
    let idx = sorted_ranges.partition_point(|r| r.stop < target);
    matches!(sorted_ranges.get(idx), Some(r) if r.start <= target && target <= r.stop)
}

/// Returns `true` if any two ranges in `sorted_ranges` overlap.
/// Runs in O(N) time in a single pass over ranges sorted by `(start, stop)`.
pub fn overlaps_self(sorted_ranges: &[UidRange]) -> bool {
    if sorted_ranges.len() < 2 {
        return false;
    }

    let mut running_max_stop = sorted_ranges[0].stop;
    for (idx, r) in sorted_ranges.iter().enumerate().skip(1) {
        if r.start <= r.stop {
            if running_max_stop >= r.start {
                return true;
            }
        } else if running_max_stop >= r.start
            && sorted_ranges[..idx].iter().any(|prev| prev.overlaps(*r))
        {
            return true;
        }

        if r.stop > running_max_stop {
            running_max_stop = r.stop;
        }
    }

    false
}

fn parse_uid_token(token: &str) -> Option<i32> {
    if token.is_empty() {
        return None;
    }

    let value: u32 = if let Some(hex) = token
        .strip_prefix("0x")
        .or_else(|| token.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(hex, 16).ok()?
    } else {
        if !token.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        token.parse::<u32>().ok()?
    };

    if value == INVALID_UID || value > i32::MAX as u32 {
        return None;
    }

    Some(value as i32)
}

/// Parses a single UID (`"10000"`) or inclusive UID range (`"10000-19999"`).
pub fn parse_uid_range_str(s: &str) -> Option<UidRange> {
    if s.is_empty() {
        return None;
    }

    match s.split_once('-') {
        None => {
            let uid = parse_uid_token(s)?;
            Some(UidRange {
                start: uid,
                stop: uid,
            })
        }
        Some((start_str, stop_str)) => {
            let start = parse_uid_token(start_str)?;
            let stop = parse_uid_token(stop_str)?;
            if stop < start {
                return None;
            }
            Some(UidRange { start, stop })
        }
    }
}

/// FFI entry point for [`has_uid`].
///
/// # Safety
/// If `count > 0`, `ranges` must be non-null, aligned, and valid for `count` elements.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_uid_ranges_has_uid(
    ranges: *const UidRange,
    count: usize,
    uid: u32,
) -> bool {
    if ranges.is_null() || count == 0 {
        return false;
    }
    let slice = unsafe { std::slice::from_raw_parts(ranges, count) };
    has_uid(slice, uid)
}

/// FFI entry point for [`overlaps_self`].
///
/// # Safety
/// If `count > 0`, `ranges` must be non-null, aligned, and valid for `count` elements.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_uid_ranges_overlaps_self(
    ranges: *const UidRange,
    count: usize,
) -> bool {
    if ranges.is_null() || count < 2 {
        return false;
    }
    let slice = unsafe { std::slice::from_raw_parts(ranges, count) };
    overlaps_self(slice)
}

/// FFI entry point for [`parse_uid_range_str`].
///
/// # Safety
/// - `s` must be a valid NUL-terminated C string if non-null.
/// - `out_start` and `out_stop` must be valid, writable pointers if non-null.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_parse_uid_range(
    s: *const c_char,
    out_start: *mut i32,
    out_stop: *mut i32,
) -> bool {
    if s.is_null() || out_start.is_null() || out_stop.is_null() {
        return false;
    }
    let c_str = unsafe { CStr::from_ptr(s) };
    let text = match c_str.to_str() {
        Ok(t) => t,
        Err(_) => return false,
    };
    match parse_uid_range_str(text) {
        Some(range) => {
            unsafe {
                *out_start = range.start;
                *out_stop = range.stop;
            }
            true
        }
        None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn test_has_uid_empty_and_single() {
        assert!(!has_uid(&[], 0));
        assert!(!has_uid(&[], 10000));

        let single = [UidRange::new(10000, 10000)];
        assert!(!has_uid(&single, 9999));
        assert!(has_uid(&single, 10000));
        assert!(!has_uid(&single, 10001));
    }

    #[test]
    fn test_has_uid_multi_range_binary_search_boundaries() {
        let ranges = [
            UidRange::new(0, 0),
            UidRange::new(1000, 1005),
            UidRange::new(10000, 19999),
            UidRange::new(100000, i32::MAX),
        ];

        assert!(has_uid(&ranges, 0));
        assert!(!has_uid(&ranges, 1));
        assert!(!has_uid(&ranges, 999));
        assert!(has_uid(&ranges, 1000));
        assert!(has_uid(&ranges, 1003));
        assert!(has_uid(&ranges, 1005));
        assert!(!has_uid(&ranges, 1006));
        assert!(!has_uid(&ranges, 9999));
        assert!(has_uid(&ranges, 10000));
        assert!(has_uid(&ranges, 15000));
        assert!(has_uid(&ranges, 19999));
        assert!(!has_uid(&ranges, 20000));
        assert!(!has_uid(&ranges, 99999));
        assert!(has_uid(&ranges, 100000));
        assert!(has_uid(&ranges, i32::MAX as u32));
    }

    #[test]
    fn test_has_uid_above_i32_max() {
        let ranges = [UidRange::new(0, i32::MAX)];
        assert!(has_uid(&ranges, i32::MAX as u32));
        assert!(!has_uid(&ranges, (i32::MAX as u32) + 1));
        assert!(!has_uid(&ranges, u32::MAX));
    }

    #[test]
    fn test_overlaps_self_empty_single_disjoint_and_adjacent() {
        assert!(!overlaps_self(&[]));
        assert!(!overlaps_self(&[UidRange::new(0, 100)]));

        let disjoint = [
            UidRange::new(0, 10),
            UidRange::new(20, 30),
            UidRange::new(100, 200),
        ];
        assert!(!overlaps_self(&disjoint));

        let adjacent = [
            UidRange::new(0, 10),
            UidRange::new(11, 20),
            UidRange::new(21, 21),
        ];
        assert!(!overlaps_self(&adjacent));
    }

    #[test]
    fn test_overlaps_self_touching_and_partial_overlaps() {
        let touching = [UidRange::new(0, 10), UidRange::new(10, 20)];
        assert!(overlaps_self(&touching));

        let partial = [
            UidRange::new(0, 10),
            UidRange::new(15, 25),
            UidRange::new(20, 30),
        ];
        assert!(overlaps_self(&partial));
    }

    #[test]
    fn test_overlaps_self_nested_ranges() {
        let nested = [
            UidRange::new(0, 100),
            UidRange::new(10, 20),
            UidRange::new(50, 60),
        ];
        assert!(overlaps_self(&nested));

        let deep_nested = [
            UidRange::new(0, 10),
            UidRange::new(20, 200),
            UidRange::new(30, 40),
            UidRange::new(50, 60),
        ];
        assert!(overlaps_self(&deep_nested));

        let degenerate_overlap = [UidRange::new(0, 100), UidRange::new(50, 20)];
        assert!(overlaps_self(&degenerate_overlap));

        let degenerate_disjoint = [UidRange::new(30, 100), UidRange::new(50, 20)];
        assert!(!overlaps_self(&degenerate_disjoint));
    }

    #[test]
    fn test_parse_uid_range_str() {
        assert_eq!(parse_uid_range_str("0"), Some(UidRange::new(0, 0)));
        assert_eq!(
            parse_uid_range_str("10000"),
            Some(UidRange::new(10000, 10000))
        );
        assert_eq!(
            parse_uid_range_str("10000-19999"),
            Some(UidRange::new(10000, 19999))
        );
        assert_eq!(
            parse_uid_range_str("10000-10000"),
            Some(UidRange::new(10000, 10000))
        );
        assert_eq!(
            parse_uid_range_str("0x100-0x200"),
            Some(UidRange::new(0x100, 0x200))
        );
        assert_eq!(
            parse_uid_range_str("2147483647"),
            Some(UidRange::new(i32::MAX, i32::MAX))
        );

        assert_eq!(parse_uid_range_str(""), None);
        assert_eq!(parse_uid_range_str("19999-10000"), None);
        assert_eq!(parse_uid_range_str("10000-"), None);
        assert_eq!(parse_uid_range_str("-10000"), None);
        assert_eq!(parse_uid_range_str("10000abc"), None);
        assert_eq!(parse_uid_range_str("10000-19999 "), None);
        assert_eq!(parse_uid_range_str(" 10000-19999"), None);
        assert_eq!(parse_uid_range_str("100-200-300"), None);
        assert_eq!(parse_uid_range_str("4294967295"), None);
        assert_eq!(parse_uid_range_str("0xffffffff"), None);
        assert_eq!(parse_uid_range_str("2147483648"), None);
    }

    #[test]
    fn test_ffi_exports() {
        let ranges = [UidRange::new(1000, 2000), UidRange::new(5000, 6000)];
        unsafe {
            assert!(netd_rs_uid_ranges_has_uid(ranges.as_ptr(), ranges.len(), 1500));
            assert!(!netd_rs_uid_ranges_has_uid(ranges.as_ptr(), ranges.len(), 3000));
            assert!(!netd_rs_uid_ranges_has_uid(std::ptr::null(), 2, 1500));
            assert!(!netd_rs_uid_ranges_overlaps_self(ranges.as_ptr(), ranges.len()));
            assert!(!netd_rs_uid_ranges_overlaps_self(std::ptr::null(), 2));

            let overlapping = [UidRange::new(0, 100), UidRange::new(50, 60)];
            assert!(netd_rs_uid_ranges_overlaps_self(
                overlapping.as_ptr(),
                overlapping.len()
            ));

            let mut start = -1;
            let mut stop = -1;
            let valid = CString::new("10000-19999").unwrap();
            assert!(netd_rs_parse_uid_range(
                valid.as_ptr(),
                &mut start,
                &mut stop
            ));
            assert_eq!((start, stop), (10000, 19999));

            let invalid = CString::new("19999-10000").unwrap();
            assert!(!netd_rs_parse_uid_range(
                invalid.as_ptr(),
                &mut start,
                &mut stop
            ));
            assert!(!netd_rs_parse_uid_range(
                std::ptr::null(),
                &mut start,
                &mut stop
            ));
        }
    }
}
