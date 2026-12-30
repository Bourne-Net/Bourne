/*
 * channel.h: Independent per-worker Bourne single-ring TX Channel owning
 * private UMEM (16 MiB THP), AF_INET proto 253 socket, single mmap'd TX ring
 * with per-slot FREE/READY ownership, single-pass copy+checksum UDP/IPv4/Eth
 * header builder, and per-channel Netlink/ARP cache.
 */

#ifndef BOURNE_CHANNEL_H_
#define BOURNE_CHANNEL_H_

#include "bourne.h"
#include "uapi.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/netlink.h>
#include <linux/rtnetlink.h>
#include <linux/sockios.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
#include <immintrin.h>
#endif

namespace Bourne {

inline constexpr uint32_t kPeerCacheBits     = 10;
inline constexpr uint32_t kPeerCacheSize     = (1u << kPeerCacheBits);
inline constexpr uint32_t kPeerCacheTtlS     = 2;
inline constexpr uint32_t kBatchStackCap     = 256;
inline constexpr uint64_t kTxStallNs         = 200000ULL; /* 200 us */
inline constexpr uint32_t kStallCheckFlushes = 4;

struct MmapTxRing {
    uint32_t              *producer    = nullptr;
    uint32_t              *consumer    = nullptr;
    uint32_t              *flags       = nullptr;
    struct bourne_tx_desc *descs       = nullptr;
    uint32_t               size        = 0;
    uint32_t               mask        = 0;
    uint32_t               cached_prod = 0;
    uint32_t               free_end    = 0;
};

enum class PeerState : uint32_t {
    kEmpty = 0,
    kOk,
    kNoRoute,
    kNoNeigh,
};

struct PeerEntry {
    uint32_t  ip;       /* Destination IPv4 in network byte order */
    PeerState state;
    time_t    expires;  /* CLOCK_MONOTONIC_COARSE seconds */
    uint8_t   mac[6];   /* Next-hop / destination MAC address */
};

namespace detail {

inline uint32_t load_acquire(const uint32_t *p) noexcept {
    return __atomic_load_n(p, __ATOMIC_ACQUIRE);
}

inline void store_release(uint32_t *p, uint32_t v) noexcept {
    __atomic_store_n(p, v, __ATOMIC_RELEASE);
}

inline uint64_t now_monotonic_ns() noexcept {
    struct timespec ts {};
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return static_cast<uint64_t>(ts.tv_sec) * 1000000000ULL +
           static_cast<uint64_t>(ts.tv_nsec);
}

inline void copy_ifname(char *dst, const char *src) noexcept {
    const size_t len = strnlen(src, IFNAMSIZ - 1);
    memcpy(dst, src, len);
    dst[len] = '\0';
}

inline uint16_t get_be16(const uint8_t *p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) |
                                 static_cast<uint16_t>(p[1]));
}

inline void put_be16(uint8_t *p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v >> 8);
    p[1] = static_cast<uint8_t>(v);
}

inline bool ring_needs_wakeup(const MmapTxRing *r) noexcept {
    return (load_acquire(r->flags) & BOURNE_RING_FLAG_NEED_WAKEUP) != 0;
}

inline bool parse_mac_str(const char *str, uint8_t out_mac[6]) noexcept {
    if (!str) return false;
    unsigned int b[6];
    if (sscanf(str, "%x:%x:%x:%x:%x:%x",
               &b[0], &b[1], &b[2], &b[3], &b[4], &b[5]) != 6) {
        return false;
    }
    for (int i = 0; i < 6; ++i) {
        out_mac[i] = static_cast<uint8_t>(b[i] & 0xffu);
    }
    return true;
}

inline bool lookup_default_gateway_ip(const char *ifname,
                                      uint32_t *out_gw_be) noexcept {
    FILE *f = fopen("/proc/net/route", "re");
    if (!f) return false;

    char line[256];
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return false;
    }

    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        char iface[64];
        unsigned int dest = 0, gw = 0, flags = 0;
        if (sscanf(line, "%63s %x %x %x", iface, &dest, &gw, &flags) == 4) {
            if (strcmp(iface, ifname) == 0 && dest == 0 && gw != 0) {
                *out_gw_be = static_cast<uint32_t>(gw);
                found = true;
                break;
            }
        }
    }
    fclose(f);
    return found;
}

/*
 * Actively trigger kernel neighbor resolution for `dst_ip_be` by emitting a
 * 0-byte UDP datagram on a throwaway kernel socket.
 */
inline void trigger_kernel_neigh(uint32_t dst_ip_be) noexcept {
    int s = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (s < 0)
        return;

    struct sockaddr_in sin {};
    sin.sin_family = AF_INET;
    sin.sin_port = htons(9);
    sin.sin_addr.s_addr = dst_ip_be;
    (void)sendto(s, "", 0, MSG_DONTWAIT,
                 reinterpret_cast<struct sockaddr *>(&sin), sizeof(sin));
    close(s);
}

inline bool lookup_proc_arp(const char *ifname, uint32_t target_ip_be,
                            uint8_t out_mac[6]) noexcept {
    FILE *f = fopen("/proc/net/arp", "re");
    if (!f) return false;

    char line[256];
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return false;
    }

    char target_str[INET_ADDRSTRLEN] = {};
    inet_ntop(AF_INET, &target_ip_be, target_str, sizeof(target_str));

    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        char ip[64], hw_type[32], flags[32], mac[64], mask[32], dev[64];
        if (sscanf(line, "%63s %31s %31s %63s %31s %63s",
                   ip, hw_type, flags, mac, mask, dev) == 6) {
            if (strcmp(dev, ifname) == 0 && strcmp(ip, target_str) == 0 &&
                strcmp(mac, "00:00:00:00:00:00") != 0) {
                found = parse_mac_str(mac, out_mac);
                if (found) break;
            }
        }
    }
    fclose(f);
    return found;
}

inline bool lookup_any_proc_arp(const char *ifname,
                                uint8_t out_mac[6]) noexcept {
    FILE *f = fopen("/proc/net/arp", "re");
    if (!f) return false;

    char line[256];
    if (!fgets(line, sizeof(line), f)) {
        fclose(f);
        return false;
    }

    bool found = false;
    while (fgets(line, sizeof(line), f)) {
        char ip[64], hw_type[32], flags[32], mac[64], mask[32], dev[64];
        if (sscanf(line, "%63s %31s %31s %63s %31s %63s",
                   ip, hw_type, flags, mac, mask, dev) == 6) {
            if (strcmp(dev, ifname) == 0 &&
                strcmp(mac, "00:00:00:00:00:00") != 0) {
                found = parse_mac_str(mac, out_mac);
                if (found) break;
            }
        }
    }
    fclose(f);
    return found;
}

inline void nl_add_attr(struct nlmsghdr *nh, unsigned short type,
                        const void *data, unsigned short len) noexcept {
    auto *rta = reinterpret_cast<struct rtattr *>(
        reinterpret_cast<uint8_t *>(nh) + NLMSG_ALIGN(nh->nlmsg_len));
    rta->rta_type = type;
    rta->rta_len = static_cast<unsigned short>(RTA_LENGTH(len));
    memcpy(RTA_DATA(rta), data, len);
    nh->nlmsg_len = NLMSG_ALIGN(nh->nlmsg_len) + RTA_ALIGN(rta->rta_len);
}

inline int nl_request(int nl_fd, uint32_t *seq_counter, struct nlmsghdr *req,
                      uint8_t *buf, size_t size) noexcept {
    if (nl_fd < 0) return -ENOTCONN;

    struct sockaddr_nl sa {};
    sa.nl_family = AF_NETLINK;

    req->nlmsg_seq = ++(*seq_counter);
    if (sendto(nl_fd, req, req->nlmsg_len, 0,
               reinterpret_cast<struct sockaddr *>(&sa), sizeof(sa)) < 0) {
        return -errno;
    }

    for (;;) {
        ssize_t n = recv(nl_fd, buf, size, 0);
        if (n < 0) {
            return -errno;
        }

        int len = static_cast<int>(n);
        for (auto *nh = reinterpret_cast<struct nlmsghdr *>(buf);
             NLMSG_OK(nh, len); nh = NLMSG_NEXT(nh, len)) {
            if (nh->nlmsg_seq != req->nlmsg_seq) {
                continue;
            }
            if (nh->nlmsg_type == NLMSG_ERROR) {
                auto *e = static_cast<struct nlmsgerr *>(NLMSG_DATA(nh));
                return e->error ? e->error : -ENOENT;
            }
            memmove(buf, nh, nh->nlmsg_len);
            return static_cast<int>(nh->nlmsg_len);
        }
    }
}

static inline uint64_t add64_carry(uint64_t a, uint64_t b) noexcept {
    uint64_t s = a + b;
    return s + (s < a);
}

static inline uint16_t csum_fold64(uint64_t sum) noexcept {
    sum = (sum & 0xffffffffu) + (sum >> 32);
    sum = (sum & 0xffffffffu) + (sum >> 32);
    uint32_t s32 = static_cast<uint32_t>(sum);
    s32 = (s32 & 0xffffu) + (s32 >> 16);
    s32 = (s32 & 0xffffu) + (s32 >> 16);
    return static_cast<uint16_t>(~s32);
}

#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
static inline bool has_avx2() noexcept {
    static int cached = -1;
    int v = __atomic_load_n(&cached, __ATOMIC_RELAXED);
    if (__builtin_expect(v < 0, 0)) {
        v = __builtin_cpu_supports("avx2") ? 1 : 0;
        __atomic_store_n(&cached, v, __ATOMIC_RELAXED);
    }
    return v != 0;
}

__attribute__((target("avx2")))
static uint64_t copy_and_csum_avx2(uint8_t *dst, const uint8_t *p,
                                   uint32_t len) noexcept {
    const __m256i zero = _mm256_setzero_si256();
    __m256i acc0 = zero;
    __m256i acc1 = zero;
    __m256i acc2 = zero;
    __m256i acc3 = zero;

    while (len >= 64) {
        __m256i v0 = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(p));
        __m256i v1 = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(p + 32));
        _mm256_storeu_si256(reinterpret_cast<__m256i *>(dst), v0);
        _mm256_storeu_si256(reinterpret_cast<__m256i *>(dst + 32), v1);
        acc0 = _mm256_add_epi32(acc0, _mm256_unpacklo_epi16(v0, zero));
        acc1 = _mm256_add_epi32(acc1, _mm256_unpackhi_epi16(v0, zero));
        acc2 = _mm256_add_epi32(acc2, _mm256_unpacklo_epi16(v1, zero));
        acc3 = _mm256_add_epi32(acc3, _mm256_unpackhi_epi16(v1, zero));
        p += 64;
        dst += 64;
        len -= 64;
    }
    if (len >= 32) {
        __m256i v0 = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(p));
        _mm256_storeu_si256(reinterpret_cast<__m256i *>(dst), v0);
        acc0 = _mm256_add_epi32(acc0, _mm256_unpacklo_epi16(v0, zero));
        acc1 = _mm256_add_epi32(acc1, _mm256_unpackhi_epi16(v0, zero));
        p += 32;
        dst += 32;
        len -= 32;
    }

    acc0 = _mm256_add_epi32(acc0, acc1);
    acc2 = _mm256_add_epi32(acc2, acc3);
    acc0 = _mm256_add_epi32(acc0, acc2);

    __m128i lo = _mm256_castsi256_si128(acc0);
    __m128i hi = _mm256_extracti128_si256(acc0, 1);
    __m128i s128 = _mm_add_epi32(lo, hi);

    uint32_t lanes[4];
    _mm_storeu_si128(reinterpret_cast<__m128i *>(lanes), s128);
    uint64_t sum = static_cast<uint64_t>(lanes[0]) +
                   static_cast<uint64_t>(lanes[1]) +
                   static_cast<uint64_t>(lanes[2]) +
                   static_cast<uint64_t>(lanes[3]);

    while (len >= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
        memcpy(dst, &w, 8);
        sum = add64_carry(sum, w);
        p += 8;
        dst += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t w;
        memcpy(&w, p, 4);
        memcpy(dst, &w, 4);
        sum = add64_carry(sum, w);
        p += 4;
        dst += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t w;
        memcpy(&w, p, 2);
        memcpy(dst, &w, 2);
        sum = add64_carry(sum, w);
        p += 2;
        dst += 2;
        len -= 2;
    }
    if (len == 1) {
        uint16_t w = 0;
        memcpy(&w, p, 1);
        *dst = *p;
        sum = add64_carry(sum, w);
    }
    return sum;
}

__attribute__((target("avx2")))
static uint64_t csum_partial_avx2(const uint8_t *p, uint32_t len) noexcept {
    const __m256i zero = _mm256_setzero_si256();
    __m256i acc0 = zero;
    __m256i acc1 = zero;
    __m256i acc2 = zero;
    __m256i acc3 = zero;

    while (len >= 64) {
        __m256i v0 = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(p));
        __m256i v1 = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(p + 32));
        acc0 = _mm256_add_epi32(acc0, _mm256_unpacklo_epi16(v0, zero));
        acc1 = _mm256_add_epi32(acc1, _mm256_unpackhi_epi16(v0, zero));
        acc2 = _mm256_add_epi32(acc2, _mm256_unpacklo_epi16(v1, zero));
        acc3 = _mm256_add_epi32(acc3, _mm256_unpackhi_epi16(v1, zero));
        p += 64;
        len -= 64;
    }
    if (len >= 32) {
        __m256i v0 = _mm256_loadu_si256(reinterpret_cast<const __m256i *>(p));
        acc0 = _mm256_add_epi32(acc0, _mm256_unpacklo_epi16(v0, zero));
        acc1 = _mm256_add_epi32(acc1, _mm256_unpackhi_epi16(v0, zero));
        p += 32;
        len -= 32;
    }

    acc0 = _mm256_add_epi32(acc0, acc1);
    acc2 = _mm256_add_epi32(acc2, acc3);
    acc0 = _mm256_add_epi32(acc0, acc2);

    __m128i lo = _mm256_castsi256_si128(acc0);
    __m128i hi = _mm256_extracti128_si256(acc0, 1);
    __m128i s128 = _mm_add_epi32(lo, hi);

    uint32_t lanes[4];
    _mm_storeu_si128(reinterpret_cast<__m128i *>(lanes), s128);
    uint64_t sum = static_cast<uint64_t>(lanes[0]) +
                   static_cast<uint64_t>(lanes[1]) +
                   static_cast<uint64_t>(lanes[2]) +
                   static_cast<uint64_t>(lanes[3]);

    while (len >= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
        sum = add64_carry(sum, w);
        p += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t w;
        memcpy(&w, p, 4);
        sum = add64_carry(sum, w);
        p += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t w;
        memcpy(&w, p, 2);
        sum = add64_carry(sum, w);
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        uint16_t w = 0;
        memcpy(&w, p, 1);
        sum = add64_carry(sum, w);
    }
    return sum;
}
#endif

/*
 * Single-pass payload copy + native-order 64-bit ones'-complement checksum.
 * Safe for arbitrary alignment and both little/big endian hosts.
 */
static inline uint64_t copy_and_csum64(uint8_t *dst, const void *src,
                                       uint32_t len) noexcept {
    const auto *p = static_cast<const uint8_t *>(src);
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (len >= 64 && has_avx2()) {
        return copy_and_csum_avx2(dst, p, len);
    }
#endif
    uint64_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;

    while (len >= 32) {
        uint64_t w0, w1, w2, w3;
        memcpy(&w0, p, 8);
        memcpy(&w1, p + 8, 8);
        memcpy(&w2, p + 16, 8);
        memcpy(&w3, p + 24, 8);
        memcpy(dst, &w0, 8);
        memcpy(dst + 8, &w1, 8);
        memcpy(dst + 16, &w2, 8);
        memcpy(dst + 24, &w3, 8);
        s0 = add64_carry(s0, w0);
        s1 = add64_carry(s1, w1);
        s2 = add64_carry(s2, w2);
        s3 = add64_carry(s3, w3);
        p += 32;
        dst += 32;
        len -= 32;
    }
    uint64_t sum = add64_carry(add64_carry(s0, s1), add64_carry(s2, s3));
    while (len >= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
        memcpy(dst, &w, 8);
        sum = add64_carry(sum, w);
        p += 8;
        dst += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t w;
        memcpy(&w, p, 4);
        memcpy(dst, &w, 4);
        sum = add64_carry(sum, w);
        p += 4;
        dst += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t w;
        memcpy(&w, p, 2);
        memcpy(dst, &w, 2);
        sum = add64_carry(sum, w);
        p += 2;
        dst += 2;
        len -= 2;
    }
    if (len == 1) {
        uint16_t w = 0;
        memcpy(&w, p, 1);
        *dst = *p;
        sum = add64_carry(sum, w);
    }
    return sum;
}

static inline uint64_t csum_partial64(const void *src, uint32_t len) noexcept {
    const auto *p = static_cast<const uint8_t *>(src);
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__))
    if (len >= 64 && has_avx2()) {
        return csum_partial_avx2(p, len);
    }
#endif
    uint64_t s0 = 0, s1 = 0, s2 = 0, s3 = 0;

    while (len >= 32) {
        uint64_t w0, w1, w2, w3;
        memcpy(&w0, p, 8);
        memcpy(&w1, p + 8, 8);
        memcpy(&w2, p + 16, 8);
        memcpy(&w3, p + 24, 8);
        s0 = add64_carry(s0, w0);
        s1 = add64_carry(s1, w1);
        s2 = add64_carry(s2, w2);
        s3 = add64_carry(s3, w3);
        p += 32;
        len -= 32;
    }
    uint64_t sum = add64_carry(add64_carry(s0, s1), add64_carry(s2, s3));
    while (len >= 8) {
        uint64_t w;
        memcpy(&w, p, 8);
        sum = add64_carry(sum, w);
        p += 8;
        len -= 8;
    }
    if (len >= 4) {
        uint32_t w;
        memcpy(&w, p, 4);
        sum = add64_carry(sum, w);
        p += 4;
        len -= 4;
    }
    if (len >= 2) {
        uint16_t w;
        memcpy(&w, p, 2);
        sum = add64_carry(sum, w);
        p += 2;
        len -= 2;
    }
    if (len == 1) {
        uint16_t w = 0;
        memcpy(&w, p, 1);
        sum = add64_carry(sum, w);
    }
    return sum;
}

}  /* namespace detail */

/*
 * Builds Ethernet (14B) + IPv4 (20B) + UDP (8B) headers in-place at `frame`,
 * using a pre-accumulated native-order 64-bit payload ones'-complement sum
 * (e.g. from `detail::copy_and_csum64()`). Computes both L3 IPv4 and L4 UDP
 * checksums per RFC 768 (0x0000 mapped to 0xffff).
 */
inline void build_udp_headers_csum(uint8_t *frame, uint32_t payload_len,
                                   const uint8_t dst_mac[6],
                                   const uint8_t src_mac[6],
                                   uint32_t src_ip_be, uint32_t dst_ip_be,
                                   uint16_t src_port_be, uint16_t dst_port_be,
                                   uint16_t ip_id,
                                   uint64_t payload_sum) noexcept {
    uint8_t *ip = frame + kEthLen;
    uint8_t *udp = ip + kIpLen;
    const uint16_t udp_len = static_cast<uint16_t>(kUdpLen + payload_len);
    const uint16_t udp_len_be = htons(udp_len);

    /* L2: Ethernet header */
    memcpy(frame, dst_mac, 6);
    memcpy(frame + 6, src_mac, 6);
    frame[12] = 0x08;
    frame[13] = 0x00;

    /* L3: IPv4 header */
    ip[0] = 0x45;
    ip[1] = 0;
    detail::put_be16(ip + 2, kIpLen + udp_len);
    detail::put_be16(ip + 4, ip_id);
    detail::put_be16(ip + 6, 0x4000);  /* Don't Fragment (DF) */
    ip[8] = 64;
    ip[9] = IPPROTO_UDP;
    ip[10] = 0;
    ip[11] = 0;
    memcpy(ip + 12, &src_ip_be, 4);
    memcpy(ip + 16, &dst_ip_be, 4);

    uint32_t ip_sum = 0;
    for (uint32_t i = 0; i < kIpLen; i += 2) {
        ip_sum += detail::get_be16(ip + i);
    }
    while (ip_sum >> 16) {
        ip_sum = (ip_sum & 0xffffu) + (ip_sum >> 16);
    }
    detail::put_be16(ip + 10, ~ip_sum & 0xffffu);

    /* L4: UDP header + RFC 768 checksum (pseudo-header + UDP header + payload) */
    memcpy(udp, &src_port_be, 2);
    memcpy(udp + 2, &dst_port_be, 2);
    memcpy(udp + 4, &udp_len_be, 2);

    uint64_t l4_sum = payload_sum;
    l4_sum = detail::add64_carry(l4_sum, src_ip_be);
    l4_sum = detail::add64_carry(l4_sum, dst_ip_be);
    l4_sum = detail::add64_carry(l4_sum, htons(IPPROTO_UDP));
    l4_sum = detail::add64_carry(l4_sum, udp_len_be);
    l4_sum = detail::add64_carry(l4_sum, src_port_be);
    l4_sum = detail::add64_carry(l4_sum, dst_port_be);
    l4_sum = detail::add64_carry(l4_sum, udp_len_be);

    uint16_t udp_csum = detail::csum_fold64(l4_sum);
    if (udp_csum == 0) {
        udp_csum = 0xffffu;
    }
    memcpy(udp + 6, &udp_csum, 2);
}

/*
 * Builds Ethernet (14B) + IPv4 (20B) + UDP (8B) headers in-place at `frame`
 * leaving the optional IPv4 UDP checksum field as 0 (RFC 768).
 */
inline void build_udp_headers_nocsum(uint8_t *frame, uint32_t payload_len,
                                     const uint8_t dst_mac[6],
                                     const uint8_t src_mac[6],
                                     uint32_t src_ip_be, uint32_t dst_ip_be,
                                     uint16_t src_port_be, uint16_t dst_port_be,
                                     uint16_t ip_id) noexcept {
    uint8_t *ip = frame + kEthLen;
    uint8_t *udp = ip + kIpLen;
    const uint16_t udp_len = static_cast<uint16_t>(kUdpLen + payload_len);
    const uint16_t udp_len_be = htons(udp_len);

    memcpy(frame, dst_mac, 6);
    memcpy(frame + 6, src_mac, 6);
    frame[12] = 0x08;
    frame[13] = 0x00;

    ip[0] = 0x45;
    ip[1] = 0;
    detail::put_be16(ip + 2, kIpLen + udp_len);
    detail::put_be16(ip + 4, ip_id);
    detail::put_be16(ip + 6, 0x4000);
    ip[8] = 64;
    ip[9] = IPPROTO_UDP;
    ip[10] = 0;
    ip[11] = 0;
    memcpy(ip + 12, &src_ip_be, 4);
    memcpy(ip + 16, &dst_ip_be, 4);

    uint32_t ip_sum = 0;
    for (uint32_t i = 0; i < kIpLen; i += 2) {
        ip_sum += detail::get_be16(ip + i);
    }
    while (ip_sum >> 16) {
        ip_sum = (ip_sum & 0xffffu) + (ip_sum >> 16);
    }
    detail::put_be16(ip + 10, ~ip_sum & 0xffffu);

    memcpy(udp, &src_port_be, 2);
    memcpy(udp + 2, &dst_port_be, 2);
    memcpy(udp + 4, &udp_len_be, 2);
    udp[6] = 0;
    udp[7] = 0;
}

/*
 * Builds Ethernet (14B) + IPv4 (20B) + UDP (8B) headers in-place at `frame`
 * assuming payload bytes are already present at `frame + kHdrLen`.
 */
inline void build_udp_headers(uint8_t *frame, uint32_t payload_len,
                              const uint8_t dst_mac[6],
                              const uint8_t src_mac[6],
                              uint32_t src_ip_be, uint32_t dst_ip_be,
                              uint16_t src_port_be, uint16_t dst_port_be,
                              uint16_t ip_id) noexcept {
    const uint64_t payload_sum =
        payload_len > 0 ? detail::csum_partial64(frame + kHdrLen, payload_len) : 0;
    build_udp_headers_csum(frame, payload_len, dst_mac, src_mac,
                           src_ip_be, dst_ip_be, src_port_be, dst_port_be,
                           ip_id, payload_sum);
}

/*
 * Single-worker independent Bourne single-ring TX Channel.
 *
 * Slot `i` (`0 .. kFrames - 1`) maps 1:1 to UMEM offset `i * kFrameSize`:
 *   - Userspace writes payload + headers, sets `status = BOURNE_DESC_READY`,
 *     and advances `tx_prod`.
 *   - Kernel sidecar TX NAPI sets `status = BOURNE_DESC_FREE` in-place upon
 *     hardware completion (lock-free across multi-HWQ out-of-order reaping).
 */
class alignas(kCacheLineSize) Channel {
public:
    Channel() noexcept = default;
    ~Channel() noexcept { close(); }

    Channel(const Channel &) = delete;
    Channel &operator=(const Channel &) = delete;

    int open(const char *ifname) noexcept {
        if (initialized_) {
            errno = EBUSY;
            return -1;
        }
        if (!ifname || ifname[0] == '\0') {
            errno = EINVAL;
            return -1;
        }

        detail::copy_ifname(ifname_, ifname);
        ifindex_ = static_cast<int>(if_nametoindex(ifname_));
        if (ifindex_ == 0) {
            fprintf(stderr, "bourne: no interface %s\n", ifname_);
            return -1;
        }

        if (read_if_info() != 0) {
            fprintf(stderr, "bourne: cannot read %s MAC/MTU: %s\n",
                    ifname_, strerror(errno));
            return -1;
        }

        if (open_dev() != 0) {
            return -1;
        }

        memset(peers_, 0, sizeof(peers_));
        ip_id_ = static_cast<uint16_t>(
            (static_cast<uintptr_t>(reinterpret_cast<uintptr_t>(this)) >> 4) ^
            static_cast<uint16_t>(getpid()));
        nl_seq_ = 0;
        nl_fd_ = socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if (nl_fd_ >= 0) {
            struct timeval tv {};
            tv.tv_sec = 1;
            (void)setsockopt(nl_fd_, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        }

        initialized_ = true;
        return 0;
    }

    void close() noexcept {
        if (initialized_) {
            flush_tx();
            reap_free_slots();
        }
        close_netlink();
        close_dev();
        initialized_ = false;
    }

    ssize_t send(const Frame *frames, uint32_t batch_size) noexcept {
        if (!initialized_ || !frames || batch_size == 0 ||
            batch_size > kFrames) {
            errno = EINVAL;
            return -EINVAL;
        }
        if (tx_error_ != 0) {
            errno = tx_error_;
            return -errno;
        }

        /* 1. Validate frame lengths & resolve next-hop MACs */
        const uint8_t *stack_macs[kBatchStackCap];
        const uint8_t **mac_array = stack_macs;
        const uint8_t **heap_macs = nullptr;
        if (batch_size > kBatchStackCap) {
            heap_macs = static_cast<const uint8_t **>(
                malloc(sizeof(const uint8_t *) * batch_size));
            if (!heap_macs) {
                errno = ENOMEM;
                return -ENOMEM;
            }
            mac_array = heap_macs;
        }

        uint32_t last_dst_ip = 0;
        uint32_t last_src_ip = 0;
        const uint8_t *last_mac = nullptr;

        for (uint32_t i = 0; i < batch_size; ++i) {
            if (!frames[i].data || frames[i].len > max_payload_) {
                if (heap_macs) free(heap_macs);
                errno = (!frames[i].data) ? EINVAL : EMSGSIZE;
                return -errno;
            }

            const uint32_t dst_ip = frames[i].peer.sin_addr.s_addr;
            const uint32_t src_ip = frames[i].local.sin_addr.s_addr != 0
                                        ? frames[i].local.sin_addr.s_addr
                                        : default_src_ip_;
            if (dst_ip == 0 || frames[i].peer.sin_port == 0) {
                if (heap_macs) free(heap_macs);
                errno = EDESTADDRREQ;
                return -EDESTADDRREQ;
            }

            if (last_mac != nullptr && dst_ip == last_dst_ip &&
                src_ip == last_src_ip) {
                mac_array[i] = last_mac;
                continue;
            }

            int rc = resolve_peer_mac(dst_ip, src_ip, &mac_array[i]);
            if (rc != 0) {
                if (heap_macs) free(heap_macs);
                errno = -rc;
                return rc;
            }

            last_dst_ip = dst_ip;
            last_src_ip = src_ip;
            last_mac = mac_array[i];
        }

        /* 2. Ensure `batch_size` contiguous FREE slots ahead of `tx_prod` */
        uint32_t avail = tx_ring_.free_end - tx_ring_.cached_prod;
        if (avail < batch_size) {
            reap_free_slots();
            avail = tx_ring_.free_end - tx_ring_.cached_prod;
        }
        if (avail < batch_size) {
            flush_tx(true);
            reap_free_slots();
            avail = tx_ring_.free_end - tx_ring_.cached_prod;
            if (avail < batch_size) {
                if (heap_macs) free(heap_macs);
                stats_.tx_again++;
                errno = EAGAIN;
                return -EAGAIN;
            }
        }

        /* 3. Encode frames into linear UMEM slots and mark descriptors READY */
        struct bourne_tx_desc *tx_descs = tx_ring_.descs;
        const uint32_t prod_base = tx_ring_.cached_prod;
        const uint32_t mask = tx_ring_.mask;
        uint64_t batch_bytes = 0;

        for (uint32_t i = 0; i < batch_size; ++i) {
            const uint32_t slot = (prod_base + i) & mask;
            const uint64_t addr = frame_offset(slot);
            uint8_t *frame_ptr = umem_ + addr;
            const uint32_t plen = frames[i].len;
            const uint32_t saddr = frames[i].local.sin_addr.s_addr != 0
                                       ? frames[i].local.sin_addr.s_addr
                                       : default_src_ip_;
            const uint32_t daddr = frames[i].peer.sin_addr.s_addr;
            const uint16_t sport = frames[i].local.sin_port;
            const uint16_t dport = frames[i].peer.sin_port;

            const uint64_t payload_sum =
                plen > 0 ? detail::copy_and_csum64(frame_ptr + kHdrLen,
                                                   frames[i].data, plen)
                         : 0;
            build_udp_headers_csum(frame_ptr, plen, mac_array[i], local_mac_,
                                   saddr, daddr, sport, dport, ip_id_++,
                                   payload_sum);

            struct bourne_tx_desc &d = tx_descs[slot];
            d.addr = addr;
            d.len = kHdrLen + plen;
            d.status = BOURNE_DESC_READY;
            batch_bytes += d.len;
        }

        if (heap_macs) free(heap_macs);

        tx_ring_.cached_prod = prod_base + batch_size;
        detail::store_release(tx_ring_.producer, tx_ring_.cached_prod);

        stats_.tx_pkts += batch_size;
        stats_.tx_bytes += batch_bytes;

        /* 4. Wake kernel sidecar TX NAPI only if NEED_WAKEUP is armed */
        flush_tx();

        return static_cast<ssize_t>(batch_size);
    }

    uint32_t reserve(ZcFrame *frames, uint32_t max_count) noexcept {
        if (!initialized_ || !frames || max_count == 0 || tx_error_ != 0) {
            errno = tx_error_ ? tx_error_ : EINVAL;
            return 0;
        }
        if (max_count > kFrames) {
            max_count = kFrames;
        }

        uint32_t avail = tx_ring_.free_end - tx_ring_.cached_prod;
        if (avail < max_count) {
            reap_free_slots();
            avail = tx_ring_.free_end - tx_ring_.cached_prod;
        }
        if (avail == 0) {
            flush_tx(true);
            reap_free_slots();
            avail = tx_ring_.free_end - tx_ring_.cached_prod;
            if (avail == 0) {
                stats_.tx_again++;
                errno = EAGAIN;
                return 0;
            }
        }

        const uint32_t n = avail < max_count ? avail : max_count;
        const uint32_t prod_base = tx_ring_.cached_prod;
        const uint32_t mask = tx_ring_.mask;
        for (uint32_t i = 0; i < n; ++i) {
            const uint32_t slot = (prod_base + i) & mask;
            frames[i].payload = umem_ + frame_offset(slot) + kHdrLen;
        }
        return n;
    }

    ssize_t commit(const ZcFrame *frames, uint32_t count) noexcept {
        if (!initialized_ || !frames || count == 0 || count > kFrames) {
            errno = EINVAL;
            return -EINVAL;
        }
        if (tx_error_ != 0) {
            errno = tx_error_;
            return -errno;
        }

        const uint32_t avail = tx_ring_.free_end - tx_ring_.cached_prod;
        if (count > avail) {
            errno = EAGAIN;
            return -EAGAIN;
        }

        /* 1. Validate frame lengths & resolve next-hop MACs */
        const uint8_t *stack_macs[kBatchStackCap];
        const uint8_t **mac_array = stack_macs;
        const uint8_t **heap_macs = nullptr;
        if (count > kBatchStackCap) {
            heap_macs = static_cast<const uint8_t **>(
                malloc(sizeof(const uint8_t *) * count));
            if (!heap_macs) {
                errno = ENOMEM;
                return -ENOMEM;
            }
            mac_array = heap_macs;
        }

        uint32_t last_dst_ip = 0;
        uint32_t last_src_ip = 0;
        const uint8_t *last_mac = nullptr;

        for (uint32_t i = 0; i < count; ++i) {
            if (frames[i].len > max_payload_) {
                if (heap_macs) free(heap_macs);
                errno = EMSGSIZE;
                return -EMSGSIZE;
            }

            const uint32_t dst_ip = frames[i].peer.sin_addr.s_addr;
            const uint32_t src_ip = frames[i].local.sin_addr.s_addr != 0
                                        ? frames[i].local.sin_addr.s_addr
                                        : default_src_ip_;
            if (dst_ip == 0 || frames[i].peer.sin_port == 0) {
                if (heap_macs) free(heap_macs);
                errno = EDESTADDRREQ;
                return -EDESTADDRREQ;
            }

            if (last_mac != nullptr && dst_ip == last_dst_ip &&
                src_ip == last_src_ip) {
                mac_array[i] = last_mac;
                continue;
            }

            int rc = resolve_peer_mac(dst_ip, src_ip, &mac_array[i]);
            if (rc != 0) {
                if (heap_macs) free(heap_macs);
                errno = -rc;
                return rc;
            }

            last_dst_ip = dst_ip;
            last_src_ip = src_ip;
            last_mac = mac_array[i];
        }

        /* 2. Build 42B Eth+IPv4+UDP headers in-place and mark descriptors READY */
        struct bourne_tx_desc *tx_descs = tx_ring_.descs;
        const uint32_t prod_base = tx_ring_.cached_prod;
        const uint32_t mask = tx_ring_.mask;
        uint64_t batch_bytes = 0;

        for (uint32_t i = 0; i < count; ++i) {
            const uint32_t slot = (prod_base + i) & mask;
            const uint64_t addr = frame_offset(slot);
            uint8_t *frame_ptr = umem_ + addr;
            const uint32_t plen = frames[i].len;
            const uint32_t saddr = frames[i].local.sin_addr.s_addr != 0
                                       ? frames[i].local.sin_addr.s_addr
                                       : default_src_ip_;
            const uint32_t daddr = frames[i].peer.sin_addr.s_addr;
            const uint16_t sport = frames[i].local.sin_port;
            const uint16_t dport = frames[i].peer.sin_port;

            if (frames[i].flags & BOURNE_ZC_FLAG_NO_CSUM) {
                build_udp_headers_nocsum(frame_ptr, plen, mac_array[i],
                                         local_mac_, saddr, daddr, sport, dport,
                                         ip_id_++);
            } else {
                const uint64_t payload_sum =
                    (frames[i].flags & BOURNE_ZC_FLAG_HAS_CSUM)
                        ? frames[i].payload_csum
                        : (plen > 0 ? detail::csum_partial64(
                                          frame_ptr + kHdrLen, plen)
                                    : 0);
                build_udp_headers_csum(frame_ptr, plen, mac_array[i],
                                       local_mac_, saddr, daddr, sport, dport,
                                       ip_id_++, payload_sum);
            }

            struct bourne_tx_desc &d = tx_descs[slot];
            d.addr = addr;
            d.len = kHdrLen + plen;
            d.status = BOURNE_DESC_READY;
            batch_bytes += d.len;
        }

        if (heap_macs) free(heap_macs);

        tx_ring_.cached_prod = prod_base + count;
        detail::store_release(tx_ring_.producer, tx_ring_.cached_prod);

        stats_.tx_pkts += count;
        stats_.tx_bytes += batch_bytes;

        flush_tx();
        return static_cast<ssize_t>(count);
    }

    uint32_t tx_prepare(uint8_t **payloads, uint32_t max_count) noexcept {
        if (!initialized_ || !payloads || max_count == 0 || tx_error_ != 0) {
            errno = tx_error_ ? tx_error_ : EINVAL;
            return 0;
        }
        if (max_count > kFrames) {
            max_count = kFrames;
        }

        uint32_t avail = tx_ring_.free_end - tx_ring_.cached_prod;
        if (avail < max_count) {
            reap_free_slots();
            avail = tx_ring_.free_end - tx_ring_.cached_prod;
        }
        if (avail == 0) {
            flush_tx(true);
            reap_free_slots();
            avail = tx_ring_.free_end - tx_ring_.cached_prod;
            if (avail == 0) {
                stats_.tx_again++;
                errno = EAGAIN;
                return 0;
            }
        }

        const uint32_t n = avail < max_count ? avail : max_count;
        const uint32_t prod_base = tx_ring_.cached_prod;
        const uint32_t mask = tx_ring_.mask;
        for (uint32_t i = 0; i < n; ++i) {
            const uint32_t slot = (prod_base + i) & mask;
            payloads[i] = umem_ + frame_offset(slot) + kHdrLen;
        }
        return n;
    }

    int tx_encode(uint32_t offset, uint32_t len, uint32_t dst_ip_be,
                  uint16_t dst_port_be, uint32_t src_ip_be,
                  uint16_t src_port_be, uint32_t flags) noexcept {
        if (__builtin_expect(!initialized_ || tx_error_ != 0, 0)) {
            errno = tx_error_ ? tx_error_ : EINVAL;
            return -errno;
        }
        if (__builtin_expect(len > max_payload_, 0)) {
            errno = EMSGSIZE;
            return -EMSGSIZE;
        }
        if (__builtin_expect(dst_ip_be == 0 || dst_port_be == 0, 0)) {
            errno = EDESTADDRREQ;
            return -EDESTADDRREQ;
        }
        const uint32_t avail = tx_ring_.free_end - tx_ring_.cached_prod;
        if (__builtin_expect(offset >= avail, 0)) {
            errno = EAGAIN;
            return -EAGAIN;
        }

        const uint32_t saddr = src_ip_be != 0 ? src_ip_be : default_src_ip_;
        const uint8_t *dst_mac = nullptr;
        if (__builtin_expect(last_peer_ok_ && dst_ip_be == last_peer_ip_ &&
                                 saddr == last_peer_src_ip_ &&
                                 (++last_peer_hits_ & 1023u) != 0,
                             1)) {
            dst_mac = last_peer_mac_;
        } else {
            int rc = resolve_peer_mac(dst_ip_be, saddr, &dst_mac);
            if (__builtin_expect(rc != 0, 0)) {
                errno = -rc;
                return rc;
            }
            last_peer_ip_ = dst_ip_be;
            last_peer_src_ip_ = saddr;
            memcpy(last_peer_mac_, dst_mac, 6);
            last_peer_ok_ = true;
            last_peer_hits_ = 0;
        }

        const uint32_t slot = (tx_ring_.cached_prod + offset) & tx_ring_.mask;
        const uint64_t addr = frame_offset(slot);
        uint8_t *frame_ptr = umem_ + addr;

        if (flags & BOURNE_ZC_FLAG_NO_CSUM) {
            build_udp_headers_nocsum(frame_ptr, len, dst_mac, local_mac_, saddr,
                                     dst_ip_be, src_port_be, dst_port_be,
                                     ip_id_++);
        } else {
            const uint64_t payload_sum =
                len > 0 ? detail::csum_partial64(frame_ptr + kHdrLen, len) : 0;
            build_udp_headers_csum(frame_ptr, len, dst_mac, local_mac_, saddr,
                                   dst_ip_be, src_port_be, dst_port_be,
                                   ip_id_++, payload_sum);
        }

        struct bourne_tx_desc &d = tx_ring_.descs[slot];
        d.addr = addr;
        d.len = kHdrLen + len;
        d.status = BOURNE_DESC_READY;
        staged_bytes_ += d.len;
        return 0;
    }

    ssize_t tx_submit(uint32_t count) noexcept {
        if (__builtin_expect(!initialized_ || count == 0 || count > kFrames,
                             0)) {
            errno = EINVAL;
            return -EINVAL;
        }
        if (__builtin_expect(tx_error_ != 0, 0)) {
            errno = tx_error_;
            return -errno;
        }
        const uint32_t avail = tx_ring_.free_end - tx_ring_.cached_prod;
        if (__builtin_expect(count > avail, 0)) {
            errno = EAGAIN;
            return -EAGAIN;
        }

        tx_ring_.cached_prod += count;
        detail::store_release(tx_ring_.producer, tx_ring_.cached_prod);

        stats_.tx_pkts += count;
        stats_.tx_bytes += staged_bytes_;
        staged_bytes_ = 0;

        flush_tx();
        return static_cast<ssize_t>(count);
    }

    void poll() noexcept {
        if (!initialized_) return;
        reap_free_slots();
        const uint32_t avail = tx_ring_.free_end - tx_ring_.cached_prod;
        flush_tx(avail < tx_ring_.size);
        reap_free_slots();
    }

    bool is_initialized() const noexcept { return initialized_; }
    uint32_t max_payload() const noexcept { return max_payload_; }
    uint32_t initial_queue_id() const noexcept { return queue_id_; }
    uint32_t pool_queues() const noexcept { return pool_queues_; }

    void get_stats(Stats *st) const noexcept {
        if (st) *st = stats_;
    }

private:
    int read_if_info() noexcept {
        int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
        if (fd < 0) return -1;

        struct ifreq ifr {};
        detail::copy_ifname(ifr.ifr_name, ifname_);

        if (ioctl(fd, SIOCGIFHWADDR, &ifr) != 0) {
            int err = errno;
            ::close(fd);
            errno = err;
            return -1;
        }
        memcpy(local_mac_, ifr.ifr_hwaddr.sa_data, 6);

        if (ioctl(fd, SIOCGIFMTU, &ifr) != 0) {
            int err = errno;
            ::close(fd);
            errno = err;
            return -1;
        }
        const uint32_t max_frame_payload = kFrameSize - kHdrLen;
        max_payload_ = static_cast<uint32_t>(ifr.ifr_mtu) - kIpLen - kUdpLen;
        if (max_payload_ > max_frame_payload) {
            max_payload_ = max_frame_payload;
        }

        if (ioctl(fd, SIOCGIFADDR, &ifr) == 0) {
            auto *sin = reinterpret_cast<struct sockaddr_in *>(&ifr.ifr_addr);
            default_src_ip_ = sin->sin_addr.s_addr;
        }

        short if_flags = 0;
        if (ioctl(fd, SIOCGIFFLAGS, &ifr) == 0) {
            if_flags = ifr.ifr_flags;
        }

        ::close(fd);

        uint32_t gw_ip_be = 0;
        if (detail::lookup_default_gateway_ip(ifname_, &gw_ip_be) &&
            detail::lookup_proc_arp(ifname_, gw_ip_be, fallback_mac_)) {
            has_fallback_mac_ = true;
        } else if (if_flags & IFF_LOOPBACK) {
            memcpy(fallback_mac_, local_mac_, 6);
            has_fallback_mac_ = true;
        }

        return 0;
    }

    uint64_t frame_offset(uint32_t slot) const noexcept {
        return static_cast<uint64_t>(slot) * frame_size_ + frame_headroom_;
    }

    int open_dev() noexcept {
        constexpr size_t kHugeAlign = 2u * 1024u * 1024u;
        constexpr uint32_t kAlignPad = 22u; /* 22 + 42 (Eth+IP+UDP) == 64B align */
        frame_size_ =
            (max_payload_ + kHdrLen + kAlignPad <= 2048u) ? 2048u : kFrameSize;
        frame_headroom_ =
            (max_payload_ + kHdrLen + kAlignPad <= frame_size_) ? kAlignPad : 0u;
        umem_len_ = static_cast<size_t>(kFrames) * frame_size_;
        umem_alloc_len_ = umem_len_ + kHugeAlign;
        void *mem = mmap(nullptr, umem_alloc_len_, PROT_READ | PROT_WRITE,
                         MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
        if (mem == MAP_FAILED) {
            umem_raw_ = nullptr;
            umem_ = nullptr;
            umem_alloc_len_ = 0;
            fprintf(stderr, "bourne: cannot allocate %zu bytes of UMEM: %s\n",
                    umem_len_, strerror(errno));
            return -1;
        }
        umem_raw_ = mem;
        const uintptr_t aligned =
            (reinterpret_cast<uintptr_t>(mem) + kHugeAlign - 1) &
            ~(kHugeAlign - 1);
        umem_ = reinterpret_cast<uint8_t *>(aligned);
#ifdef MADV_HUGEPAGE
        madvise(umem_, umem_len_, MADV_HUGEPAGE);
#endif
        memset(umem_, 0, umem_len_);

        dev_fd_ = ::socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, BOURNE_IPPROTO);
        if (dev_fd_ < 0) {
            int err = errno;
            fprintf(stderr, "bourne: socket(AF_INET, proto=%u) failed: %s\n",
                    BOURNE_IPPROTO, strerror(err));
            close_dev();
            errno = err;
            return -1;
        }

        struct bourne_umem_reg ureg {};
        ureg.abi_version = BOURNE_ABI_VERSION;
        ureg.frame_size = frame_size_;
        ureg.ring_entries = kFrames;
        ureg.flags = 0;
        ureg.umem_addr =
            static_cast<uint64_t>(reinterpret_cast<uintptr_t>(umem_));
        ureg.umem_len = umem_len_;

        if (::setsockopt(dev_fd_, SOL_BOURNE, BOURNE_SO_UMEM_REG,
                         &ureg, sizeof(ureg)) != 0) {
            int err = errno;
            fprintf(stderr, "bourne: setsockopt(UMEM_REG) failed: %s\n",
                    strerror(err));
            close_dev();
            errno = err;
            return -1;
        }

        struct sockaddr_bourne sba {};
        sba.sba_family = AF_INET;
        sba.sba_flags = 0;
        sba.sba_ifindex = static_cast<uint32_t>(ifindex_);
        sba.sba_queue_id = BOURNE_QUEUE_AUTO;
        sba.sba_reserved = 0;

        if (::bind(dev_fd_, reinterpret_cast<const struct sockaddr *>(&sba),
                   sizeof(sba)) != 0) {
            int err = errno;
            fprintf(stderr,
                    "bourne: binding %s to sidecar TX pool failed: %s\n",
                    ifname_, strerror(err));
            close_dev();
            errno = err;
            return -1;
        }

        struct bourne_ring_info rinfo {};
        socklen_t rinfo_len = sizeof(rinfo);
        if (::getsockopt(dev_fd_, SOL_BOURNE, BOURNE_SO_RING_INFO,
                         &rinfo, &rinfo_len) != 0 ||
            rinfo_len < offsetof(struct bourne_ring_info, queue_id)) {
            int err = errno ? errno : EINVAL;
            fprintf(stderr, "bourne: getsockopt(RING_INFO) failed: %s\n",
                    strerror(err));
            close_dev();
            errno = err;
            return -1;
        }
        queue_id_ = (rinfo_len >= offsetof(struct bourne_ring_info, pool_queues))
                        ? rinfo.queue_id
                        : 0;
        pool_queues_ = (rinfo_len >= offsetof(struct bourne_ring_info, reserved))
                           ? rinfo.pool_queues
                           : 1;

        rings_map_len_ = static_cast<size_t>(rinfo.mmap_len);
        void *rmap = mmap(nullptr, rings_map_len_, PROT_READ | PROT_WRITE,
                          MAP_SHARED | MAP_POPULATE, dev_fd_, 0);
        if (rmap == MAP_FAILED) {
            int err = errno;
            fprintf(stderr, "bourne: mmap(bourne socket) failed: %s\n",
                    strerror(err));
            rings_map_len_ = 0;
            close_dev();
            errno = err;
            return -1;
        }
        rings_map_ = rmap;

        auto *hdr = static_cast<struct bourne_mmap_rings *>(rmap);
        auto *rbase = static_cast<uint8_t *>(rmap);

        tx_ring_.producer = &hdr->tx_prod;
        tx_ring_.consumer = &hdr->tx_cons;
        tx_ring_.flags = &hdr->tx_flags;
        tx_ring_.descs =
            reinterpret_cast<struct bourne_tx_desc *>(rbase + rinfo.tx_desc_off);
        tx_ring_.size = kFrames;
        tx_ring_.mask = kFrames - 1;
        tx_ring_.cached_prod = hdr->tx_prod;
        tx_ring_.free_end = hdr->tx_prod + kFrames;

        last_tx_cons_ = hdr->tx_cons;
        last_tx_progress_ns_ = 0;
        no_progress_flushes_ = 0;
        staged_bytes_ = 0;
        last_peer_ok_ = false;
        last_peer_hits_ = 0;
        kick_inflight_ = false;
        tx_error_ = 0;
        return 0;
    }

    void close_dev() noexcept {
        tx_ring_ = MmapTxRing{};
        if (rings_map_) {
            munmap(rings_map_, rings_map_len_);
            rings_map_ = nullptr;
            rings_map_len_ = 0;
        }
        if (dev_fd_ >= 0) {
            ::close(dev_fd_);
            dev_fd_ = -1;
        }
        if (umem_raw_) {
            munmap(umem_raw_, umem_alloc_len_);
            umem_raw_ = nullptr;
            umem_ = nullptr;
            umem_len_ = 0;
            umem_alloc_len_ = 0;
        }
    }

    void close_netlink() noexcept {
        if (nl_fd_ >= 0) {
            ::close(nl_fd_);
            nl_fd_ = -1;
        }
    }

    void reap_free_slots() noexcept {
        const struct bourne_tx_desc *descs = tx_ring_.descs;
        uint32_t freed = 0;

        while ((tx_ring_.free_end - tx_ring_.cached_prod) < tx_ring_.size) {
            const uint32_t slot = tx_ring_.free_end & tx_ring_.mask;
            if (detail::load_acquire(&descs[slot].status) != BOURNE_DESC_FREE) {
                break;
            }
            tx_ring_.free_end++;
            freed++;
        }

        stats_.reaped_frames += freed;
    }

    void kick_tx() noexcept {
        if (::sendto(dev_fd_, nullptr, 0, MSG_DONTWAIT, nullptr, 0) < 0 &&
            (errno == EPIPE || errno == ENXIO || errno == ENETDOWN ||
             errno == EIO)) {
            if (tx_error_ == 0) {
                tx_error_ = errno;
                stats_.tx_errors++;
            }
        }
        stats_.tx_kicks++;
    }

    void flush_tx(bool force_reap_kick = false) noexcept {
        __atomic_thread_fence(__ATOMIC_SEQ_CST);

        const uint32_t cons = detail::load_acquire(tx_ring_.consumer);
        if (cons != last_tx_cons_) {
            last_tx_cons_ = cons;
            kick_inflight_ = false;
            last_tx_progress_ns_ = 0;
            no_progress_flushes_ = 0;
            if (cons == tx_ring_.cached_prod) {
                if (force_reap_kick && detail::ring_needs_wakeup(&tx_ring_)) {
                    kick_inflight_ = true;
                    kick_tx();
                }
                return;
            }
            if (detail::ring_needs_wakeup(&tx_ring_)) {
                kick_inflight_ = true;
                kick_tx();
                return;
            }
            stats_.tx_kicks_avoided++;
            return;
        }

        if (cons == tx_ring_.cached_prod) {
            if (force_reap_kick && detail::ring_needs_wakeup(&tx_ring_)) {
                kick_inflight_ = true;
                kick_tx();
            }
            return;
        }

        if (detail::ring_needs_wakeup(&tx_ring_)) {
            last_tx_cons_ = cons;
            kick_inflight_ = true;
            last_tx_progress_ns_ = 0;
            no_progress_flushes_ = 0;
            kick_tx();
            return;
        }

        /*
         * Avoid clock_gettime on brief back-to-back submits while CPU 0 is
         * draining the previous batch; only sample the clock on idle/reap
         * pressure or once consecutive flushes observe no consumer progress.
         */
        if (!force_reap_kick && ++no_progress_flushes_ < kStallCheckFlushes) {
            stats_.tx_kicks_avoided++;
            return;
        }

        const uint64_t now = detail::now_monotonic_ns();
        if (last_tx_progress_ns_ == 0) {
            last_tx_progress_ns_ = now;
        } else if (now - last_tx_progress_ns_ >= kTxStallNs) {
            last_tx_cons_ = cons;
            kick_inflight_ = true;
            last_tx_progress_ns_ = now;
            no_progress_flushes_ = 0;
            kick_tx();
            return;
        }

        stats_.tx_kicks_avoided++;
    }

    int resolve_peer_mac(uint32_t dst_ip_be, uint32_t src_ip_be,
                         const uint8_t **out_mac) noexcept {
        const uint32_t slot =
            (dst_ip_be * 0x9e3779b1u) >> (32 - kPeerCacheBits);
        PeerEntry &p = peers_[slot];

        struct timespec ts {};
        clock_gettime(CLOCK_MONOTONIC_COARSE, &ts);
        if (p.state != PeerState::kEmpty && p.ip == dst_ip_be &&
            ts.tv_sec < p.expires) {
            if (p.state == PeerState::kOk) {
                *out_mac = p.mac;
                return 0;
            }
            return (p.state == PeerState::kNoNeigh) ? -EHOSTUNREACH
                                                    : -ENETUNREACH;
        }

        p.ip = dst_ip_be;
        p.expires = ts.tv_sec + kPeerCacheTtlS;

        uint32_t via_ip_be = dst_ip_be;
        if (nl_route_lookup(dst_ip_be, src_ip_be, &via_ip_be) == 0 &&
            nl_neigh_lookup(via_ip_be, p.mac) == 0) {
            p.state = PeerState::kOk;
            *out_mac = p.mac;
            return 0;
        }

        if (detail::lookup_proc_arp(ifname_, dst_ip_be, p.mac)) {
            p.state = PeerState::kOk;
            *out_mac = p.mac;
            return 0;
        }

        if (has_fallback_mac_) {
            memcpy(p.mac, fallback_mac_, 6);
            p.state = PeerState::kOk;
            *out_mac = p.mac;
            return 0;
        }

        if (detail::lookup_any_proc_arp(ifname_, p.mac)) {
            memcpy(fallback_mac_, p.mac, 6);
            has_fallback_mac_ = true;
            p.state = PeerState::kOk;
            *out_mac = p.mac;
            return 0;
        }

        detail::trigger_kernel_neigh(dst_ip_be);
        p.state = PeerState::kNoNeigh;
        return -EHOSTUNREACH;
    }

    int nl_route_lookup(uint32_t dst_ip_be, uint32_t src_ip_be,
                        uint32_t *via_ip_be) noexcept {
        struct {
            struct nlmsghdr nh;
            struct rtmsg    rt;
            uint8_t         attrs[64];
        } req {};

        req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg));
        req.nh.nlmsg_type = RTM_GETROUTE;
        req.nh.nlmsg_flags = NLM_F_REQUEST;
        req.rt.rtm_family = AF_INET;
        req.rt.rtm_dst_len = 32;
        detail::nl_add_attr(&req.nh, RTA_DST, &dst_ip_be, 4);
        if (src_ip_be != 0) {
            detail::nl_add_attr(&req.nh, RTA_SRC, &src_ip_be, 4);
        }

        uint8_t buf[4096];
        int len = detail::nl_request(nl_fd_, &nl_seq_, &req.nh, buf, sizeof(buf));
        if (len < 0) return -ENETUNREACH;

        auto *nh = reinterpret_cast<struct nlmsghdr *>(buf);
        auto *rt = static_cast<struct rtmsg *>(NLMSG_DATA(nh));
        if (rt->rtm_type != RTN_UNICAST && rt->rtm_type != RTN_LOCAL) {
            return -ENETUNREACH;
        }

        *via_ip_be = dst_ip_be;
        int oif = 0;
        int paylen = static_cast<int>(RTM_PAYLOAD(nh));
        for (struct rtattr *rta = RTM_RTA(rt); RTA_OK(rta, paylen);
             rta = RTA_NEXT(rta, paylen)) {
            if (rta->rta_type == RTA_OIF) {
                memcpy(&oif, RTA_DATA(rta), sizeof(oif));
            } else if (rta->rta_type == RTA_GATEWAY) {
                memcpy(via_ip_be, RTA_DATA(rta), 4);
            }
        }

        if (rt->rtm_type == RTN_LOCAL) return 0;
        return (oif == ifindex_) ? 0 : -ENETUNREACH;
    }

    int nl_neigh_lookup(uint32_t via_ip_be, uint8_t mac[6]) noexcept {
        struct {
            struct nlmsghdr nh;
            struct ndmsg    nd;
            uint8_t         attrs[32];
        } req {};

        req.nh.nlmsg_len = NLMSG_LENGTH(sizeof(struct ndmsg));
        req.nh.nlmsg_type = RTM_GETNEIGH;
        req.nh.nlmsg_flags = NLM_F_REQUEST;
        req.nd.ndm_family = AF_INET;
        req.nd.ndm_ifindex = ifindex_;
        detail::nl_add_attr(&req.nh, NDA_DST, &via_ip_be, 4);

        uint8_t buf[4096];
        int len = detail::nl_request(nl_fd_, &nl_seq_, &req.nh, buf, sizeof(buf));
        if (len >= 0) {
            auto *nh = reinterpret_cast<struct nlmsghdr *>(buf);
            auto *nd = static_cast<struct ndmsg *>(NLMSG_DATA(nh));
            if (!(nd->ndm_state & (NUD_INCOMPLETE | NUD_FAILED))) {
                int paylen = static_cast<int>(
                    NLMSG_PAYLOAD(nh, sizeof(struct ndmsg)));
                for (auto *rta = reinterpret_cast<struct rtattr *>(
                         reinterpret_cast<uint8_t *>(nd) +
                         NLMSG_ALIGN(sizeof(struct ndmsg)));
                     RTA_OK(rta, paylen); rta = RTA_NEXT(rta, paylen)) {
                    if (rta->rta_type == NDA_LLADDR && RTA_PAYLOAD(rta) == 6) {
                        memcpy(mac, RTA_DATA(rta), 6);
                        return 0;
                    }
                }
            }
        }

        if (detail::lookup_proc_arp(ifname_, via_ip_be, mac)) {
            return 0;
        }
        return -EHOSTUNREACH;
    }

    bool       initialized_ = false;
    int        ifindex_ = 0;
    int        dev_fd_ = -1;
    int        nl_fd_ = -1;
    uint32_t   nl_seq_ = 0;
    uint32_t   queue_id_ = 0;
    uint32_t   pool_queues_ = 0;
    uint32_t   max_payload_ = 0;
    uint32_t   default_src_ip_ = 0;
    uint16_t   ip_id_ = 0;
    char       ifname_[IFNAMSIZ] = {};
    uint8_t    local_mac_[6] = {};
    uint8_t    fallback_mac_[6] = {};
    bool       has_fallback_mac_ = false;

    void      *umem_raw_ = nullptr;
    size_t     umem_alloc_len_ = 0;
    uint8_t   *umem_ = nullptr;
    size_t     umem_len_ = 0;
    void      *rings_map_ = nullptr;
    size_t     rings_map_len_ = 0;

    MmapTxRing tx_ring_{};
    uint32_t   frame_size_ = kFrameSize;
    uint32_t   frame_headroom_ = 0;
    uint32_t   last_tx_cons_ = 0;
    uint64_t   last_tx_progress_ns_ = 0;
    uint32_t   no_progress_flushes_ = 0;
    uint64_t   staged_bytes_ = 0;
    uint32_t   last_peer_ip_ = 0;
    uint32_t   last_peer_src_ip_ = 0;
    uint32_t   last_peer_hits_ = 0;
    uint8_t    last_peer_mac_[6] = {};
    bool       last_peer_ok_ = false;
    bool       kick_inflight_ = false;
    int        tx_error_ = 0;

    Stats      stats_{};
    PeerEntry  peers_[kPeerCacheSize] = {};
};

}  /* namespace Bourne */

#endif  /* BOURNE_CHANNEL_H_ */
