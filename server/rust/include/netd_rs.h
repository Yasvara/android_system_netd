/*
 * Copyright (C) 2026 Yasvara OS
 * SPDX-License-Identifier: Apache-2.0
 *
 * C FFI declarations for libnetd_rs — zero-dependency, SM8735-hardware-optimized
 * Rust core for netd (NEON SIMD, HW CRC32C, memory-safe Netlink/CIDR/packet parsers).
 */

#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    int32_t start;
    int32_t stop;
} NetdRsUidRange;

typedef struct {
    uint8_t family;
    uint8_t dst_len;
    uint8_t src_len;
    uint8_t table_u8;
    uint8_t protocol;
    uint8_t scope;
    uint8_t rtm_type;
    uint8_t flags_ok;
    uint32_t table_id;
    uint32_t oif;
    uint32_t priority;
    uint8_t has_dst;
    uint8_t has_gw;
    uint8_t dst_addr[16];
    uint8_t gw_addr[16];
} NetdRsParsedRtmRoute;

typedef struct {
    uint8_t valid;
    uint8_t has_tcp_info;
    uint8_t has_mark;
    uint8_t _pad;
    uint32_t tcp_info_offset;
    uint32_t tcp_info_len;
    uint32_t fwmark;
} NetdRsInetDiagAttrs;

typedef struct {
    uint8_t valid;
    uint8_t family;
    int32_t ip_next_header;
    int32_t src_port;
    int32_t dst_port;
    uint8_t src_ip_bytes[16];
    uint8_t dst_ip_bytes[16];
    char src_ip_str[46];
    char dst_ip_str[46];
} NetdRsWakeupPacketInfo;

typedef struct {
    uint16_t net_id;
    uint8_t explicitly_selected;
    uint8_t protected_from_vpn;
    uint8_t permission;
    uint8_t uid_billing_done;
    uint16_t _pad;
} NetdRsFwmarkFields;

typedef struct {
    uint8_t state;
    uint8_t _pad[3];
    uint32_t rtt_us;
    uint32_t rttvar_us;
    uint32_t segs_out;
    uint32_t lost;
    uint32_t retrans;
    uint32_t total_retrans;
} NetdRsTcpInfoSummary;

/* cidr_parse.rs */
int32_t netd_rs_parse_prefix(const char* prefix, uint8_t* family, uint8_t* address, int32_t size,
                             uint8_t* prefixlen);
bool netd_rs_cidr_contains_v4(uint32_t net_be, uint8_t prefix_len, uint32_t addr_be);
bool netd_rs_cidr_contains_v6(const uint8_t* net, uint8_t prefix_len, const uint8_t* addr);

/* iface_simd.rs */
bool netd_rs_is_iface_name(const uint8_t* ptr, size_t len);
bool netd_rs_is_valid_iptables_str(const uint8_t* ptr, size_t len);
uint32_t netd_rs_hash_iface_name(const uint8_t* ptr, size_t len);

/* netlink_rtm.rs */
uint32_t netd_rs_get_rtm_u32_attr(const uint8_t* nlh, size_t max_bytes, int32_t attribute);
bool netd_rs_parse_rtm_route(const uint8_t* nlh, size_t len, NetdRsParsedRtmRoute* out);

/* sock_diag_parse.rs */
bool netd_rs_parse_inet_diag_attrs(const uint8_t* nlh, size_t max_bytes,
                                   NetdRsInetDiagAttrs* out);
bool netd_rs_is_loopback_socket(uint8_t family, const uint8_t* src, const uint8_t* dst);

/* uid_ranges.rs */
bool netd_rs_uid_ranges_has_uid(const NetdRsUidRange* ranges, size_t count, uint32_t uid);
bool netd_rs_uid_ranges_overlaps_self(const NetdRsUidRange* ranges, size_t count);
bool netd_rs_parse_uid_range(const char* s, int32_t* out_start, int32_t* out_stop);

/* wakeup_pkt.rs */
bool netd_rs_parse_wakeup_ip_packet(int32_t ethertype, const uint8_t* payload, size_t payload_len,
                                    NetdRsWakeupPacketInfo* out);

/* route_table_cache.rs */
bool netd_rs_is_v4_local_prefix(uint32_t addr_be);
uint32_t netd_rs_route_table_for_ifindex(uint32_t ifindex, bool local);

/* fwmark_bits.rs */
NetdRsFwmarkFields netd_rs_fwmark_decode(uint32_t raw);
uint32_t netd_rs_fwmark_encode(NetdRsFwmarkFields fields);
bool netd_rs_extract_tcp_info(const uint8_t* raw, size_t len, NetdRsTcpInfoSummary* out);

#ifdef __cplusplus
}
#endif
