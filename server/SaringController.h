/*
 * SPDX-FileCopyrightText: The Yasvara Project
 * SPDX-License-Identifier: Apache-2.0
 */

#pragma once

#include <sys/types.h>

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// vendor/yasvara/saring/src/ffi.rs
extern "C" {
void saring_init();
bool saring_evaluate_domain(uint32_t uid, const char* name);
const void* saring_dns_ops();
bool saring_begin();
bool saring_append(const uint8_t* chunk, size_t len);
int64_t saring_commit();
void saring_configure(bool enabled, const int32_t* exempt_ids, size_t exempt_len,
                      int32_t pause_seconds);
void saring_set_options(uint8_t dns_mode, uint8_t safesearch, const int32_t* blocked_ids,
                        size_t blocked_len);
size_t saring_stats(int64_t* out, size_t cap);
size_t saring_log(bool clear, uint8_t* out, size_t cap);
void saring_on_network_change(uint32_t netid, bool force);
}

namespace android::net::saring {

inline constexpr uint32_t kOpsMagic = 0x53524E47u;  // "SRNG"

inline void init() { saring_init(); }
inline void onNetworkChange(uint32_t netid, bool force = false) {
    saring_on_network_change(netid, force);
}
inline bool evaluateDomain(uid_t uid, const char* name) { return saring_evaluate_domain(uid, name); }
inline const void* dnsOps() { return saring_dns_ops(); }
inline bool begin() { return saring_begin(); }
inline bool append(const std::vector<uint8_t>& chunk) {
    return saring_append(chunk.data(), chunk.size());
}
inline int64_t commit() { return saring_commit(); }

inline void configure(bool enabled, const std::vector<int32_t>& exemptAppIds, int32_t pauseSeconds) {
    saring_configure(enabled, exemptAppIds.data(), exemptAppIds.size(), pauseSeconds);
}

inline void setOptions(int32_t dnsMode, int32_t safesearch,
                       const std::vector<int32_t>& blockedAppIds) {
    saring_set_options(static_cast<uint8_t>(dnsMode), static_cast<uint8_t>(safesearch),
                       blockedAppIds.data(), blockedAppIds.size());
}

inline std::vector<int64_t> stats() {
    int64_t buf[6]{};
    const size_t n = saring_stats(buf, 6);
    return std::vector<int64_t>(buf, buf + n);
}

inline std::vector<std::string> log(bool clear) {
    // 256 entries * ~280 bytes fits comfortably in 96 KiB.
    std::string raw(96 * 1024, '\0');
    const size_t n = saring_log(clear, reinterpret_cast<uint8_t*>(raw.data()), raw.size());
    raw.resize(n);
    std::vector<std::string> out;
    size_t start = 0;
    while (start < raw.size()) {
        size_t nl = raw.find('\n', start);
        if (nl == std::string::npos) nl = raw.size();
        if (nl > start) out.emplace_back(raw.data() + start, nl - start);
        start = nl + 1;
    }
    return out;
}

}  // namespace android::net::saring
