//! Zero-dependency IPv4 local-prefix classifier, AOSP route-table calculator,
//! and fixed-capacity open-addressed interface-to-table cache for `netd`.

pub const RT_TABLE_UNSPEC: u32 = 0;
pub const ROUTE_TABLE_OFFSET_FROM_INDEX: u32 = 1000;
pub const ROUTE_TABLE_OFFSET_FROM_INDEX_FOR_LOCAL: u32 = 1_000_000_000;

const IFACE_KEY_LEN: usize = 16;
const CACHE_CAPACITY: usize = 64;
const CACHE_MASK: usize = CACHE_CAPACITY - 1;
const TOMBSTONE_REHASH_THRESHOLD: usize = CACHE_CAPACITY / 4;

const MASK_16: u32 = 0xFFFF_0000u32.to_be();
const MASK_12: u32 = 0xFFF0_0000u32.to_be();
const MASK_10: u32 = 0xFFC0_0000u32.to_be();
const MASK_8: u32 = 0xFF00_0000u32.to_be();

const PREFIX_LINK_LOCAL: u32 = 0xA9FE_0000u32.to_be();
const PREFIX_CGNAT: u32 = 0x6440_0000u32.to_be();
const PREFIX_RFC1918_10: u32 = 0x0A00_0000u32.to_be();
const PREFIX_RFC1918_172: u32 = 0xAC10_0000u32.to_be();
const PREFIX_RFC1918_192: u32 = 0xC0A8_0000u32.to_be();

#[inline]
pub const fn is_v4_local_prefix(addr_be: u32) -> bool {
    let link_local = (addr_be & MASK_16) == PREFIX_LINK_LOCAL;
    let cgnat = (addr_be & MASK_10) == PREFIX_CGNAT;
    let rfc1918_10 = (addr_be & MASK_8) == PREFIX_RFC1918_10;
    let rfc1918_172 = (addr_be & MASK_12) == PREFIX_RFC1918_172;
    let rfc1918_192 = (addr_be & MASK_16) == PREFIX_RFC1918_192;
    link_local | cgnat | rfc1918_10 | rfc1918_172 | rfc1918_192
}

#[inline]
pub const fn route_table_for_ifindex(ifindex: u32, local: bool) -> u32 {
    if ifindex == 0 {
        return RT_TABLE_UNSPEC;
    }
    let offset = if local {
        ROUTE_TABLE_OFFSET_FROM_INDEX_FOR_LOCAL
    } else {
        ROUTE_TABLE_OFFSET_FROM_INDEX
    };
    ifindex.saturating_add(offset)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
enum SlotState {
    Empty = 0,
    Occupied = 1,
    Tombstone = 2,
}

#[derive(Clone, Copy, Debug)]
struct CacheSlot {
    key: [u8; IFACE_KEY_LEN],
    key_len: u8,
    state: SlotState,
    table: u32,
}

impl CacheSlot {
    const EMPTY: Self = Self {
        key: [0u8; IFACE_KEY_LEN],
        key_len: 0,
        state: SlotState::Empty,
        table: 0,
    };
}

#[inline]
fn pack_key(iface: &[u8]) -> Option<([u8; IFACE_KEY_LEN], u8)> {
    let len = iface.len();
    if len == 0 || len > IFACE_KEY_LEN {
        return None;
    }
    let mut buf = [0u8; IFACE_KEY_LEN];
    buf[..len].copy_from_slice(iface);
    Some((buf, len as u8))
}

#[derive(Clone, Debug)]
pub struct IfaceTableCache {
    slots: [CacheSlot; CACHE_CAPACITY],
    len: usize,
    tombstones: usize,
}

impl Default for IfaceTableCache {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl IfaceTableCache {
    #[inline]
    pub const fn new() -> Self {
        Self {
            slots: [CacheSlot::EMPTY; CACHE_CAPACITY],
            len: 0,
            tombstones: 0,
        }
    }

    #[inline]
    pub const fn len(&self) -> usize {
        self.len
    }

    #[inline]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn insert(&mut self, iface: &[u8], global_table: u32) -> bool {
        let (key, key_len) = match pack_key(iface) {
            Some(k) => k,
            None => return false,
        };
        let start = (crate::iface_simd::hash_iface_name(iface) as usize) & CACHE_MASK;
        let mut first_tombstone: Option<usize> = None;

        for step in 0..CACHE_CAPACITY {
            let idx = (start + step) & CACHE_MASK;
            match self.slots[idx].state {
                SlotState::Occupied => {
                    if self.slots[idx].key_len == key_len && self.slots[idx].key == key {
                        self.slots[idx].table = global_table;
                        return true;
                    }
                }
                SlotState::Tombstone => {
                    if first_tombstone.is_none() {
                        first_tombstone = Some(idx);
                    }
                }
                SlotState::Empty => {
                    let target = match first_tombstone {
                        Some(tomb_idx) => {
                            self.tombstones -= 1;
                            tomb_idx
                        }
                        None => idx,
                    };
                    self.slots[target] = CacheSlot {
                        key,
                        key_len,
                        state: SlotState::Occupied,
                        table: global_table,
                    };
                    self.len += 1;
                    return true;
                }
            }
        }

        if let Some(tomb_idx) = first_tombstone {
            self.tombstones -= 1;
            self.slots[tomb_idx] = CacheSlot {
                key,
                key_len,
                state: SlotState::Occupied,
                table: global_table,
            };
            self.len += 1;
            return true;
        }

        false
    }

    pub fn get(&self, iface: &[u8]) -> Option<u32> {
        let (key, key_len) = pack_key(iface)?;
        let start = (crate::iface_simd::hash_iface_name(iface) as usize) & CACHE_MASK;

        for step in 0..CACHE_CAPACITY {
            let slot = &self.slots[(start + step) & CACHE_MASK];
            match slot.state {
                SlotState::Empty => return None,
                SlotState::Occupied if slot.key_len == key_len && slot.key == key => {
                    return Some(slot.table);
                }
                SlotState::Occupied | SlotState::Tombstone => continue,
            }
        }

        None
    }

    pub fn remove(&mut self, iface: &[u8]) -> bool {
        let (key, key_len) = match pack_key(iface) {
            Some(k) => k,
            None => return false,
        };
        let start = (crate::iface_simd::hash_iface_name(iface) as usize) & CACHE_MASK;

        for step in 0..CACHE_CAPACITY {
            let idx = (start + step) & CACHE_MASK;
            match self.slots[idx].state {
                SlotState::Empty => return false,
                SlotState::Occupied
                    if self.slots[idx].key_len == key_len && self.slots[idx].key == key =>
                {
                    self.len -= 1;
                    if self.len == 0 {
                        self.clear();
                        return true;
                    }

                    let next_idx = (idx + 1) & CACHE_MASK;
                    if self.slots[next_idx].state == SlotState::Empty {
                        self.slots[idx] = CacheSlot::EMPTY;
                    } else {
                        self.slots[idx] = CacheSlot {
                            key: [0u8; IFACE_KEY_LEN],
                            key_len: 0,
                            state: SlotState::Tombstone,
                            table: 0,
                        };
                        self.tombstones += 1;
                        if self.tombstones >= TOMBSTONE_REHASH_THRESHOLD {
                            self.rehash_in_place();
                        }
                    }
                    return true;
                }
                SlotState::Occupied | SlotState::Tombstone => continue,
            }
        }

        false
    }

    pub fn clear(&mut self) {
        self.slots = [CacheSlot::EMPTY; CACHE_CAPACITY];
        self.len = 0;
        self.tombstones = 0;
    }

    fn rehash_in_place(&mut self) {
        let old_slots = self.slots;
        self.clear();
        for slot in &old_slots {
            if slot.state == SlotState::Occupied {
                let len = slot.key_len as usize;
                let _ = self.insert(&slot.key[..len], slot.table);
            }
        }
    }
}

#[no_mangle]
pub extern "C" fn netd_rs_is_v4_local_prefix(addr_be: u32) -> bool {
    is_v4_local_prefix(addr_be)
}

#[no_mangle]
pub extern "C" fn netd_rs_route_table_for_ifindex(ifindex: u32, local: bool) -> u32 {
    route_table_for_ifindex(ifindex, local)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[inline]
    fn v4_be(a: u8, b: u8, c: u8, d: u8) -> u32 {
        u32::from(Ipv4Addr::new(a, b, c, d)).to_be()
    }

    #[test]
    fn test_v4_local_prefix_all_five_ranges() {
        let positives = [
            (169, 254, 0, 0),
            (169, 254, 1, 1),
            (169, 254, 255, 255),
            (100, 64, 0, 0),
            (100, 100, 50, 1),
            (100, 127, 255, 255),
            (10, 0, 0, 0),
            (10, 42, 0, 1),
            (10, 255, 255, 255),
            (172, 16, 0, 0),
            (172, 20, 10, 5),
            (172, 31, 255, 255),
            (192, 168, 0, 0),
            (192, 168, 1, 1),
            (192, 168, 255, 255),
        ];

        for (a, b, c, d) in positives {
            let addr = v4_be(a, b, c, d);
            assert!(is_v4_local_prefix(addr));
            assert!(netd_rs_is_v4_local_prefix(addr));
        }
    }

    #[test]
    fn test_v4_local_prefix_boundary_negatives() {
        let negatives = [
            (169, 253, 255, 255),
            (169, 255, 0, 0),
            (100, 63, 255, 255),
            (100, 128, 0, 0),
            (9, 255, 255, 255),
            (11, 0, 0, 0),
            (172, 15, 255, 255),
            (172, 32, 0, 0),
            (192, 167, 255, 255),
            (192, 169, 0, 0),
            (8, 8, 8, 8),
            (1, 1, 1, 1),
            (0, 0, 0, 0),
            (255, 255, 255, 255),
        ];

        for (a, b, c, d) in negatives {
            let addr = v4_be(a, b, c, d);
            assert!(!is_v4_local_prefix(addr));
            assert!(!netd_rs_is_v4_local_prefix(addr));
        }
    }

    #[test]
    fn test_route_table_for_ifindex_and_ffi() {
        assert_eq!(route_table_for_ifindex(0, false), RT_TABLE_UNSPEC);
        assert_eq!(route_table_for_ifindex(0, true), RT_TABLE_UNSPEC);
        assert_eq!(route_table_for_ifindex(1, false), 1001);
        assert_eq!(route_table_for_ifindex(1, true), 1_000_000_001);
        assert_eq!(netd_rs_route_table_for_ifindex(15, false), 1015);
        assert_eq!(netd_rs_route_table_for_ifindex(15, true), 1_000_000_015);
    }

    #[test]
    fn test_cache_insert_get_update_remove_clear() {
        let mut cache = IfaceTableCache::new();
        assert!(cache.is_empty());
        assert_eq!(cache.get(b"wlan0"), None);

        assert!(cache.insert(b"wlan0", 1024));
        assert!(cache.insert(b"rmnet_data0", 1010));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(b"wlan0"), Some(1024));
        assert_eq!(cache.get(b"rmnet_data0"), Some(1010));

        assert!(cache.insert(b"wlan0", 1099));
        assert_eq!(cache.len(), 2);
        assert_eq!(cache.get(b"wlan0"), Some(1099));

        assert!(cache.remove(b"wlan0"));
        assert!(!cache.remove(b"wlan0"));
        assert_eq!(cache.get(b"wlan0"), None);
        assert_eq!(cache.len(), 1);

        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn test_cache_wifi_5g_churn_tombstones() {
        let mut cache = IfaceTableCache::new();
        let rmnet_ifaces: [&[u8]; 8] = [
            b"rmnet_data0",
            b"rmnet_data1",
            b"rmnet_data2",
            b"rmnet_data3",
            b"rmnet_data4",
            b"rmnet_data5",
            b"rmnet_data6",
            b"rmnet_data7",
        ];

        assert!(cache.insert(b"lo", 1001));

        for round in 0u32..512 {
            let base = 1000 + round * 16;
            assert!(cache.insert(b"wlan0", base));
            for (i, iface) in rmnet_ifaces.iter().enumerate() {
                assert!(cache.insert(iface, base + 1 + i as u32));
            }
            assert_eq!(cache.len(), 10);
            assert!(cache.remove(b"wlan0"));
            for iface in &rmnet_ifaces {
                assert!(cache.remove(iface));
            }
            assert_eq!(cache.len(), 1);
            assert!(cache.tombstones < TOMBSTONE_REHASH_THRESHOLD);
        }
    }

    #[test]
    fn test_cache_full_capacity_and_key_bounds() {
        let mut cache = IfaceTableCache::new();
        assert!(!cache.insert(b"", 1001));
        assert!(!cache.insert(b"iface_name_too_long_17", 1001));

        assert!(cache.insert(b"0123456789abcdef", 1064));
        for i in 1..CACHE_CAPACITY {
            let name = format!("if{}", i);
            assert!(cache.insert(name.as_bytes(), 1000 + i as u32));
        }
        assert_eq!(cache.len(), CACHE_CAPACITY);
        assert!(!cache.insert(b"overflow0", 2000));

        assert!(cache.remove(b"if1"));
        assert!(cache.insert(b"overflow0", 2000));
        assert_eq!(cache.get(b"overflow0"), Some(2000));
    }
}
