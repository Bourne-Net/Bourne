/*
 * Unit and multi-worker concurrency tests for per-worker single-ring Bourne TX.
 */

#include "bourne.h"
#include "channel.h"

#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <net/if.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include <atomic>
#include <thread>
#include <vector>

namespace {

void test_single_ring_status_protocol() {
    struct bourne_tx_desc descs[Bourne::kFrames] {};
    constexpr uint32_t mask = Bourne::kFrames - 1;
    uint32_t prod = 0;
    uint32_t free_end = Bourne::kFrames;

    for (unsigned round = 0; round < 4; ++round) {
        for (uint32_t i = 0; i < Bourne::kFrames; ++i) {
            assert((free_end - prod) > 0);
            const uint32_t slot = prod & mask;
            assert(descs[slot].status == BOURNE_DESC_FREE);
            descs[slot].addr = static_cast<uint64_t>(slot) * Bourne::kFrameSize;
            descs[slot].len = 64;
            descs[slot].status = BOURNE_DESC_READY;
            prod++;
        }
        assert(free_end == prod);

        /* Simulate out-of-order multi-HWQ completion (odd slots first, then even) */
        for (uint32_t i = 1; i < Bourne::kFrames; i += 2) {
            descs[i].status = BOURNE_DESC_FREE;
        }
        while ((free_end - prod) < Bourne::kFrames &&
               descs[free_end & mask].status == BOURNE_DESC_FREE) {
            free_end++;
        }
        assert(free_end == prod); /* Blocked on oldest in-flight slot 0 */

        for (uint32_t i = 0; i < Bourne::kFrames; i += 2) {
            descs[i].status = BOURNE_DESC_FREE;
        }
        while ((free_end - prod) < Bourne::kFrames &&
               descs[free_end & mask].status == BOURNE_DESC_FREE) {
            free_end++;
        }
        assert((free_end - prod) == Bourne::kFrames);
    }

    printf("[PASS] Single-ring per-slot FREE/READY status & out-of-order completion\n");
}

void test_multiworker_independent_channels(const char *ifname) {
    constexpr uint32_t kNumWorkers = 4;
    /* Send 4x kFrames per worker to verify ring wraparound */
    constexpr uint32_t kBatchSize = 16;
    constexpr uint32_t kBatchesPerWorker = (4 * Bourne::kFrames) / kBatchSize;

    bourne_channel_t *probe = bourne_open(ifname);
    if (!probe) {
        printf("[SKIP] bourne_open(\"%s\") failed: %s\n",
               ifname, strerror(errno));
        return;
    }
    const uint32_t max_payload = bourne_max_payload(probe);
    bourne_close(probe);

    printf("[INFO] bourne_open(\"%s\") succeeded (single-ring sidecar pool, max_payload=%u)\n",
           ifname, max_payload);

    std::atomic<uint64_t> total_sent_frames{0};
    std::atomic<uint64_t> total_tx_pkts{0};
    std::atomic<uint64_t> total_tx_bytes{0};
    std::atomic<uint64_t> total_kicks{0};
    std::atomic<uint64_t> total_reaped{0};

    std::vector<std::thread> threads;
    threads.reserve(kNumWorkers);

    for (uint32_t w = 0; w < kNumWorkers; ++w) {
        threads.emplace_back([w, ifname, &total_sent_frames, &total_tx_pkts,
                              &total_tx_bytes, &total_kicks, &total_reaped]() {
            bourne_channel_t *ch = bourne_open(ifname);
            assert(ch != nullptr);

            char payload[128];
            memset(payload, 'A' + static_cast<int>(w), sizeof(payload));

            struct sockaddr_in peer {};
            peer.sin_family = AF_INET;
            peer.sin_port = htons(3000);
            inet_pton(AF_INET, "127.0.0.1", &peer.sin_addr);

            struct sockaddr_in local {};
            local.sin_family = AF_INET;
            local.sin_port = htons(static_cast<uint16_t>(10000 + w));
            inet_pton(AF_INET, "127.0.0.1", &local.sin_addr);

            bourne_frame_t batch[kBatchSize];
            for (uint32_t i = 0; i < kBatchSize; ++i) {
                batch[i].data = payload;
                batch[i].len = sizeof(payload);
                batch[i].peer = peer;
                batch[i].local = local;
            }

            uint64_t w_sent = 0;
            for (uint32_t b = 0; b < kBatchesPerWorker; ++b) {
                for (;;) {
                    ssize_t rc = bourne_send(ch, batch, kBatchSize);
                    if (rc == static_cast<ssize_t>(kBatchSize)) {
                        w_sent += static_cast<uint64_t>(rc);
                        break;
                    }
                    assert(rc == -EAGAIN);
                    bourne_poll(ch);
                }
            }

            bourne_poll(ch);
            bourne_stats_t st {};
            bourne_get_stats(ch, &st);
            bourne_close(ch);

            total_sent_frames.fetch_add(w_sent, std::memory_order_relaxed);
            total_tx_pkts.fetch_add(st.tx_pkts, std::memory_order_relaxed);
            total_tx_bytes.fetch_add(st.tx_bytes, std::memory_order_relaxed);
            total_kicks.fetch_add(st.tx_kicks, std::memory_order_relaxed);
            total_reaped.fetch_add(st.reaped_frames, std::memory_order_relaxed);
        });
    }

    for (auto &t : threads) {
        t.join();
    }

    const uint64_t expected =
        static_cast<uint64_t>(kNumWorkers) * kBatchesPerWorker * kBatchSize;
    assert(total_sent_frames.load() == expected);
    assert(total_tx_pkts.load() == expected);

    printf("[PASS] Multi-worker independent single-ring bourne_send (%u workers): "
           "sent=%lu pkts, tx_bytes=%lu, kicks=%lu, reaped=%lu\n",
           kNumWorkers,
           static_cast<unsigned long>(total_tx_pkts.load()),
           static_cast<unsigned long>(total_tx_bytes.load()),
           static_cast<unsigned long>(total_kicks.load()),
           static_cast<unsigned long>(total_reaped.load()));
}

uint16_t ref_udp4_csum_be(uint32_t src_ip_be, uint32_t dst_ip_be,
                          const uint8_t *udp, uint32_t udp_len) {
    uint32_t sum = 0;
    const auto add_be16 = [&sum](uint8_t hi, uint8_t lo) {
        sum += (static_cast<uint32_t>(hi) << 8) | static_cast<uint32_t>(lo);
    };
    uint8_t s[4], d[4];
    memcpy(s, &src_ip_be, 4);
    memcpy(d, &dst_ip_be, 4);
    add_be16(s[0], s[1]);
    add_be16(s[2], s[3]);
    add_be16(d[0], d[1]);
    add_be16(d[2], d[3]);
    sum += IPPROTO_UDP;
    sum += udp_len;

    for (uint32_t i = 0; i + 1 < udp_len; i += 2) {
        if (i == 6) continue;
        add_be16(udp[i], udp[i + 1]);
    }
    if (udp_len & 1u) {
        add_be16(udp[udp_len - 1], 0);
    }
    while (sum >> 16) {
        sum = (sum & 0xffffu) + (sum >> 16);
    }
    uint16_t res = static_cast<uint16_t>(~sum & 0xffffu);
    return res == 0 ? 0xffffu : res;
}

void test_udp4_checksum() {
    const uint8_t dst_mac[6] = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff};
    const uint8_t src_mac[6] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66};
    uint32_t src_ip = 0, dst_ip = 0;
    inet_pton(AF_INET, "10.10.1.1", &src_ip);
    inet_pton(AF_INET, "10.10.1.2", &dst_ip);
    const uint16_t sport = htons(12345);
    const uint16_t dport = htons(3000);

    const uint32_t lens[] = {0, 1, 2, 3, 4, 7, 8, 15, 16, 31, 32, 33, 63, 64, 1200, 1471, 1472};
    uint8_t src_buf[1500];
    for (uint32_t i = 0; i < sizeof(src_buf); ++i) {
        src_buf[i] = static_cast<uint8_t>((i * 73u + 19u) & 0xffu);
    }

    for (uint32_t plen : lens) {
        for (uint32_t align_off = 0; align_off < 8; ++align_off) {
            uint8_t frame1[2048] {};
            uint8_t frame2[2048] {};

            const uint64_t psum =
                plen > 0 ? Bourne::detail::copy_and_csum64(
                               frame1 + Bourne::kHdrLen, src_buf + align_off, plen)
                         : 0;
            Bourne::build_udp_headers_csum(frame1, plen, dst_mac, src_mac,
                                           src_ip, dst_ip, sport, dport, 0x1234, psum);

            if (plen > 0) {
                memcpy(frame2 + Bourne::kHdrLen, src_buf + align_off, plen);
            }
            const uint64_t psum_api = bourne_csum_partial(frame2 + Bourne::kHdrLen, plen);
            Bourne::build_udp_headers_csum(frame2, plen, dst_mac, src_mac,
                                           src_ip, dst_ip, sport, dport, 0x1234, psum_api);

            assert(memcmp(frame1, frame2, Bourne::kHdrLen + plen) == 0);
            if (plen > 0) {
                assert(memcmp(frame1 + Bourne::kHdrLen, src_buf + align_off, plen) == 0);
            }

            Bourne::build_udp_headers(frame2, plen, dst_mac, src_mac,
                                      src_ip, dst_ip, sport, dport, 0x1234);
            assert(memcmp(frame1, frame2, Bourne::kHdrLen + plen) == 0);

            const uint8_t *udp = frame1 + Bourne::kEthLen + Bourne::kIpLen;
            const uint16_t got_be = Bourne::detail::get_be16(udp + 6);
            const uint16_t exp_be = ref_udp4_csum_be(src_ip, dst_ip, udp, Bourne::kUdpLen + plen);
            assert(got_be == exp_be);
            assert(got_be != 0);
        }
    }

    /* RFC 768 edge case: computed checksum 0x0000 must be encoded as 0xffff */
    {
        uint8_t frame[256] {};
        uint8_t probe[2] = {0x00, 0x00};
        Bourne::build_udp_headers(frame, 2, dst_mac, src_mac,
                                  src_ip, dst_ip, sport, dport, 1);
        const uint8_t *udp = frame + Bourne::kEthLen + Bourne::kIpLen;
        probe[0] = udp[6];
        probe[1] = udp[7];
        const uint64_t psum = Bourne::detail::copy_and_csum64(frame + Bourne::kHdrLen, probe, 2);
        Bourne::build_udp_headers_csum(frame, 2, dst_mac, src_mac,
                                       src_ip, dst_ip, sport, dport, 1, psum);
        assert(Bourne::detail::get_be16(udp + 6) == 0xffffu);
        assert(ref_udp4_csum_be(src_ip, dst_ip, udp, Bourne::kUdpLen + 2) == 0xffffu);
    }

    printf("[PASS] IPv4 UDP L4 checksum (copy_and_csum64 + build_udp_headers + RFC 768 0->0xffff)\n");
}

}  /* namespace */

int main(int argc, char **argv) {
    const char *ifname = (argc > 1) ? argv[1] : "eth1";

    test_single_ring_status_protocol();
    test_udp4_checksum();
    test_multiworker_independent_channels(ifname);

    return 0;
}
