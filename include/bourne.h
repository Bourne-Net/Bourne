/*
 * Bourne: Per-worker independent-UMEM single-ring zero-copy UDP TX library.
 *
 * Each worker opens its own independent channel with private UMEM and a single
 * mmap'd TX ring (`status = FREE/READY` per descriptor, no completion ring);
 * `bourne.ko` runs as a kernel sidecar TX pool that dynamically steers channels
 * across NIC HW queues and completes descriptors in-place without locks.
 *
 * Public interface:
 *   - bourne_open(ifname)
 *   - bourne_send(ch, frames, batch_size)
 *   - bourne_poll(ch)
 *   - bourne_close(ch)
 */

#ifndef BOURNE_H_
#define BOURNE_H_

#include <netinet/in.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct bourne_channel bourne_channel_t;

typedef struct bourne_frame {
    const void          *data;   /* UDP payload buffer */
    uint32_t             len;    /* UDP payload length in bytes */
    struct sockaddr_in   peer;   /* Destination IPv4 address and port (network byte order) */
    struct sockaddr_in   local;  /* Source IPv4 address and port (network byte order) */
} bourne_frame_t;

#define BOURNE_ZC_FLAG_NO_CSUM   (1u << 0)  /* Leave IPv4 UDP checksum as 0 (RFC 768) */
#define BOURNE_ZC_FLAG_HAS_CSUM  (1u << 1)  /* payload_csum already populated by caller */

typedef struct bourne_zc_frame {
    uint8_t             *payload;      /* Writable UMEM payload pointer (set by bourne_reserve) */
    uint32_t             len;          /* UDP payload length in bytes (set by caller) */
    uint32_t             flags;        /* BOURNE_ZC_FLAG_* bitmask (set by caller) */
    uint64_t             payload_csum; /* Optional native-order 64-bit payload csum */
    struct sockaddr_in   peer;         /* Destination IPv4 address and port (network byte order) */
    struct sockaddr_in   local;        /* Source IPv4 address and port (network byte order) */
} bourne_zc_frame_t;

typedef struct bourne_stats {
    uint64_t             tx_pkts;            /* Datagrams submitted to TX ring */
    uint64_t             tx_bytes;           /* Total Ethernet frame bytes submitted */
    uint64_t             tx_again;           /* bourne_send calls failed with EAGAIN */
    uint64_t             tx_kicks;           /* Kernel TX wakeup sendto() calls */
    uint64_t             tx_kicks_avoided;   /* Flushes absorbed by active sidecar NAPI */
    uint64_t             reaped_frames;      /* Slots observed FREE again on single ring */
    uint64_t             tx_errors;          /* Permanent TX wakeup errors */
} bourne_stats_t;

/*
 * Creates an independent Bourne TX channel on `ifname` with its own private
 * UMEM (`kFrames * kFrameSize`) and single mmap'd TX ring connected to the
 * kernel sidecar TX pool for `ifname`.
 * Returns a non-NULL channel handle on success, or NULL with errno set.
 */
bourne_channel_t *bourne_open(const char *ifname);

/*
 * Encodes `batch_size` UDP datagrams (Eth + IPv4 + UDP + RFC 768 checksum)
 * directly into `ch`'s private UMEM and submits them to `ch`'s single TX ring
 * without cross-worker locking.
 *
 * Returns `batch_size` on success, or a negative errno on error.
 */
ssize_t bourne_send(bourne_channel_t *ch, const bourne_frame_t *frames,
                    uint32_t batch_size);

/*
 * Zero-copy direct-UMEM batch TX:
 *   1. `bourne_reserve()` reserves up to `max_count` contiguous FREE UMEM slots
 *      and fills `frames[i].payload` with writable pointers inside `ch`'s UMEM.
 *      Does not advance `tx_prod`, so unused reserved slots need no release.
 *   2. Caller writes payloads directly into `frames[i].payload` (optionally
 *      computing `payload_csum = bourne_csum_partial(...)` while L1-hot).
 *   3. `bourne_commit()` writes 42B Eth+IPv4+UDP headers in-place, marks the
 *      `count` descriptors READY, advances `tx_prod`, and kicks TX if needed.
 */
uint32_t bourne_reserve(bourne_channel_t *ch, bourne_zc_frame_t *frames,
                        uint32_t max_count);
ssize_t bourne_commit(bourne_channel_t *ch, const bourne_zc_frame_t *frames,
                      uint32_t count);
uint64_t bourne_csum_partial(const void *data, uint32_t len);

/*
 * L1d-hot streaming zero-copy TX (single-pass per-packet header encoding):
 *   1. `bourne_tx_prepare()` ensures up to `max_count` contiguous FREE slots
 *      ahead of `tx_prod` and fills `payloads[0..n-1]` with writable UMEM
 *      payload pointers (64B-aligned on standard MTU).
 *   2. Caller writes each payload directly into `payloads[offset]`.
 *   3. `bourne_tx_encode()` immediately computes the UDP checksum (unless
 *      BOURNE_ZC_FLAG_NO_CSUM), writes the 42B Eth+IPv4+UDP header in-place
 *      while L1d-hot, and populates the TX descriptor (`status = READY`).
 *   4. `bourne_tx_submit()` publishes `count` encoded descriptors with a
 *      single `tx_prod` release store and wakes sidecar TX NAPI if needed.
 */
uint32_t bourne_tx_prepare(bourne_channel_t *ch, uint8_t **payloads,
                           uint32_t max_count);
int bourne_tx_encode(bourne_channel_t *ch, uint32_t offset, uint32_t len,
                     uint32_t dst_ip_be, uint16_t dst_port_be,
                     uint32_t src_ip_be, uint16_t src_port_be,
                     uint32_t flags);
ssize_t bourne_tx_submit(bourne_channel_t *ch, uint32_t count);

/* Drive slot reclamation and wakeup when no further sends are expected. */
void bourne_poll(bourne_channel_t *ch);

/*
 * Flushes pending frames, unmaps ring/UMEM, closes the kernel channel socket,
 * and frees `ch`. Safe to pass NULL.
 */
void bourne_close(bourne_channel_t *ch);

/*
 * Queries per-channel runtime properties and statistics.
 */
uint32_t bourne_max_payload(const bourne_channel_t *ch);
void bourne_get_stats(const bourne_channel_t *ch, bourne_stats_t *st);

#ifdef __cplusplus
}  /* extern "C" */

namespace Bourne {

inline constexpr uint32_t kCacheLineSize = 64;
inline constexpr uint32_t kFrameSize     = 4096;
inline constexpr uint32_t kFrames        = 4096;  /* Single-ring slots & UMEM frames (16 MiB = 8x 2MB THP) */
inline constexpr uint32_t kEthLen        = 14;
inline constexpr uint32_t kIpLen         = 20;
inline constexpr uint32_t kUdpLen        = 8;
inline constexpr uint32_t kHdrLen        = kEthLen + kIpLen + kUdpLen;  /* 42 bytes */

using Frame = ::bourne_frame_t;
using ZcFrame = ::bourne_zc_frame_t;
using Stats = ::bourne_stats_t;

}  /* namespace Bourne */

#endif  /* __cplusplus */

#endif  /* BOURNE_H_ */
