//! Zero-dependency SIMD-accelerated interface name validation, iptables string
//! validation, and hardware Castagnoli CRC32C hashing for AOSP `netd`.

#[cfg(target_arch = "aarch64")]
use std::arch::aarch64::{
    __crc32cb, __crc32cd, vandq_u8, vceqq_u8, vcgeq_u8, vcleq_u8, vdupq_n_u8, vld1q_u8, vminvq_u8,
    vorrq_u8,
};

/// Maximum interface name length (`IFNAMSIZ` in `<net/if.h>`).
pub const IFNAMSIZ: usize = 16;

/// Reflected Castagnoli CRC32C polynomial (`0x1EDC_6F41` bit-reversed).
const CRC32C_POLY_REFLECTED: u32 = 0x82F6_3B78;

/// Compile-time 256-entry lookup table for software Castagnoli CRC32C.
const fn make_crc32c_table() -> [u32; 256] {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ CRC32C_POLY_REFLECTED;
            } else {
                crc >>= 1;
            }
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
}

const CRC32C_TABLE: [u32; 256] = make_crc32c_table();

#[inline(always)]
fn is_valid_body_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b':' | b'-')
}

#[inline]
fn all_valid_body_bytes_scalar(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| is_valid_body_byte(b))
}

#[cfg(any(not(target_arch = "aarch64"), test))]
#[inline]
fn is_iface_name_scalar(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > IFNAMSIZ {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }
    all_valid_body_bytes_scalar(&bytes[1..])
}

/// Validates 16 contiguous bytes against `[A-Za-z0-9_.:-]` in parallel using NEON.
///
/// # Safety
/// `ptr` must be valid for reads of 16 bytes.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn is_valid_16_neon(ptr: *const u8) -> bool {
    unsafe {
        let v = vld1q_u8(ptr);

        let is_digit = vandq_u8(vcgeq_u8(v, vdupq_n_u8(b'0')), vcleq_u8(v, vdupq_n_u8(b'9')));
        let is_upper = vandq_u8(vcgeq_u8(v, vdupq_n_u8(b'A')), vcleq_u8(v, vdupq_n_u8(b'Z')));
        let is_lower = vandq_u8(vcgeq_u8(v, vdupq_n_u8(b'a')), vcleq_u8(v, vdupq_n_u8(b'z')));

        let is_underscore = vceqq_u8(v, vdupq_n_u8(b'_'));
        let is_dot = vceqq_u8(v, vdupq_n_u8(b'.'));
        let is_colon = vceqq_u8(v, vdupq_n_u8(b':'));
        let is_dash = vceqq_u8(v, vdupq_n_u8(b'-'));

        let alnum = vorrq_u8(is_digit, vorrq_u8(is_upper, is_lower));
        let punct = vorrq_u8(
            vorrq_u8(is_underscore, is_dot),
            vorrq_u8(is_colon, is_dash),
        );
        let valid = vorrq_u8(alnum, punct);

        vminvq_u8(valid) == 0xFF
    }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn is_iface_name_neon(bytes: &[u8]) -> bool {
    if bytes.is_empty() || bytes.len() > IFNAMSIZ {
        return false;
    }
    if !bytes[0].is_ascii_alphanumeric() {
        return false;
    }

    let mut buf = [b'a'; IFNAMSIZ];
    buf[..bytes.len()].copy_from_slice(bytes);

    unsafe { is_valid_16_neon(buf.as_ptr()) }
}

#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "neon")]
unsafe fn is_valid_iptables_str_neon(bytes: &[u8]) -> bool {
    let mut chunks = bytes.chunks_exact(16);
    for chunk in &mut chunks {
        if !unsafe { is_valid_16_neon(chunk.as_ptr()) } {
            return false;
        }
    }
    all_valid_body_bytes_scalar(chunks.remainder())
}

/// Validates an interface name using exact AOSP `NetdConstants::isIfaceName` semantics.
pub fn is_iface_name(bytes: &[u8]) -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { is_iface_name_neon(bytes) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        is_iface_name_scalar(bytes)
    }
}

/// Validates an iptables-restore token using exact AOSP
/// `NetdConstants::isValidIptablesRestoreString` semantics.
pub fn is_valid_iptables_str(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    {
        unsafe { is_valid_iptables_str_neon(bytes) }
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        all_valid_body_bytes_scalar(bytes)
    }
}

/// Portable software Castagnoli CRC32C (RFC 3720).
fn crc32c_software(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in bytes {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32C_TABLE[idx];
    }
    !crc
}

/// Hardware Castagnoli CRC32C using AArch64 `__crc32cd` / `__crc32cb`.
#[cfg(target_arch = "aarch64")]
#[target_feature(enable = "crc")]
unsafe fn hash_iface_name_crc32c(bytes: &[u8]) -> u32 {
    let mut crc = !0u32;
    let mut chunks = bytes.chunks_exact(8);
    for chunk in &mut chunks {
        let word = u64::from_le_bytes([
            chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
        ]);
        crc = __crc32cd(crc, word);
    }
    for &b in chunks.remainder() {
        crc = __crc32cb(crc, b);
    }
    !crc
}

/// Computes the Castagnoli CRC32C hash of an interface name.
pub fn hash_iface_name(bytes: &[u8]) -> u32 {
    #[cfg(target_arch = "aarch64")]
    {
        if std::arch::is_aarch64_feature_detected!("crc") {
            return unsafe { hash_iface_name_crc32c(bytes) };
        }
    }
    crc32c_software(bytes)
}

/// FFI entry point for [`is_iface_name`].
///
/// # Safety
/// If `len > 0`, `ptr` must be non-null and valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_is_iface_name(ptr: *const u8, len: usize) -> bool {
    if ptr.is_null() || len == 0 {
        return false;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    is_iface_name(slice)
}

/// FFI entry point for [`is_valid_iptables_str`].
///
/// # Safety
/// If `len > 0`, `ptr` must be non-null and valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_is_valid_iptables_str(ptr: *const u8, len: usize) -> bool {
    if ptr.is_null() || len == 0 {
        return false;
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    is_valid_iptables_str(slice)
}

/// FFI entry point for [`hash_iface_name`].
///
/// # Safety
/// If `len > 0`, `ptr` must be non-null and valid for reads of `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn netd_rs_hash_iface_name(ptr: *const u8, len: usize) -> u32 {
    if ptr.is_null() || len == 0 {
        return hash_iface_name(&[]);
    }
    let slice = unsafe { std::slice::from_raw_parts(ptr, len) };
    hash_iface_name(slice)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_iface_names() {
        for name in [
            "a",
            "0",
            "wlan0",
            "rmnet_data0",
            "rmnet_data0:1",
            "v4-rmnet_data0",
            "eth0.100",
            "Z9_.:-az09",
        ] {
            assert!(is_iface_name(name.as_bytes()), "expected valid: {name}");
            assert!(is_iface_name_scalar(name.as_bytes()));
        }
    }

    #[test]
    fn invalid_iface_names() {
        for name in [
            "",
            "../etc",
            "_wlan0",
            "-wlan0",
            ".wlan0",
            ":wlan0",
            "wlan 0",
            "wlan0\0",
            "wlan0/1",
            "wlan0;rm",
        ] {
            assert!(!is_iface_name(name.as_bytes()), "expected invalid: {name}");
            assert!(!is_iface_name_scalar(name.as_bytes()));
        }
        assert!(!is_iface_name(b"wlan0\x80"));
    }

    #[test]
    fn iface_name_length_boundaries() {
        let len_16 = b"a234567890123456";
        let len_17 = b"a2345678901234567";
        assert_eq!(len_16.len(), IFNAMSIZ);
        assert_eq!(len_17.len(), IFNAMSIZ + 1);
        assert!(is_iface_name(len_16));
        assert!(!is_iface_name(len_17));
    }

    #[test]
    fn valid_and_invalid_iptables_strings() {
        assert!(!is_valid_iptables_str(b""));
        assert!(is_valid_iptables_str(b"-A"));
        assert!(is_valid_iptables_str(b"_chain:1.2-test"));
        assert!(is_valid_iptables_str(b"0123456789abcdef"));
        assert!(is_valid_iptables_str(
            b"oem_fwd_rmnet_data0:1.2-3456789abcdef"
        ));

        assert!(!is_valid_iptables_str(b"../etc"));
        assert!(!is_valid_iptables_str(b"0123456789abcdef "));
        assert!(!is_valid_iptables_str(b"0123456789abcde;0123456789abcdef"));
        assert!(!is_valid_iptables_str(b"0123456789abcdef0123456789abcde\n"));
    }

    #[test]
    fn crc32c_rfc3720_check_value() {
        assert_eq!(crc32c_software(b"123456789"), 0xE306_9283);
        assert_eq!(hash_iface_name(b"123456789"), 0xE306_9283);
    }

    #[test]
    fn crc32c_hw_sw_parity_across_lengths() {
        let sample = b"v4-rmnet_data0:1.eth0-0123456789abcdef";
        for len in 0..=sample.len() {
            let slice = &sample[..len];
            assert_eq!(
                hash_iface_name(slice),
                crc32c_software(slice),
                "CRC32C mismatch at len={len}"
            );
        }
    }

    #[test]
    fn ffi_entry_points_and_null_handling() {
        let wlan = b"wlan0";
        let bad = b"../etc";
        let check = b"123456789";

        unsafe {
            assert!(netd_rs_is_iface_name(wlan.as_ptr(), wlan.len()));
            assert!(!netd_rs_is_iface_name(bad.as_ptr(), bad.len()));
            assert!(!netd_rs_is_iface_name(std::ptr::null(), 5));
            assert!(!netd_rs_is_iface_name(wlan.as_ptr(), 0));

            assert!(netd_rs_is_valid_iptables_str(wlan.as_ptr(), wlan.len()));
            assert!(!netd_rs_is_valid_iptables_str(bad.as_ptr(), bad.len()));
            assert!(!netd_rs_is_valid_iptables_str(std::ptr::null(), 5));
            assert!(!netd_rs_is_valid_iptables_str(wlan.as_ptr(), 0));

            assert_eq!(
                netd_rs_hash_iface_name(check.as_ptr(), check.len()),
                0xE306_9283
            );
            assert_eq!(netd_rs_hash_iface_name(std::ptr::null(), 0), 0);
            assert_eq!(netd_rs_hash_iface_name(wlan.as_ptr(), 0), 0);
        }
    }

    #[test]
    fn exhaustive_single_byte_scalar_parity() {
        for b in 0u8..=255u8 {
            let single = [b];
            assert_eq!(is_iface_name(&single), is_iface_name_scalar(&single));

            let second = [b'a', b];
            assert_eq!(is_iface_name(&second), is_iface_name_scalar(&second));
            assert_eq!(
                is_valid_iptables_str(&single),
                all_valid_body_bytes_scalar(&single)
            );
        }
    }
}
