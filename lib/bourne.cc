/*
 * bourne.cc: C API entry points (`bourne_open`, `bourne_send`, `bourne_poll`,
 * `bourne_close`) wrapping independent per-worker `Bourne::Channel` instances.
 *
 * Uses `posix_memalign` + placement new / explicit destructor so `libbourne.a`
 * has ZERO runtime dependency on `libstdc++` (links cleanly from pure C / Rust).
 */

#include "bourne.h"
#include "channel.h"

#include <errno.h>
#include <stdlib.h>
#include <new>

struct bourne_channel {
    Bourne::Channel ch;
};

extern "C" {

bourne_channel_t *bourne_open(const char *ifname) {
    void *raw = nullptr;
    const size_t align = alignof(bourne_channel) < sizeof(void *)
                             ? sizeof(void *)
                             : alignof(bourne_channel);
    if (posix_memalign(&raw, align, sizeof(bourne_channel)) != 0 || !raw) {
        errno = ENOMEM;
        return nullptr;
    }

    auto *handle = new (raw) bourne_channel();
    if (handle->ch.open(ifname) != 0) {
        int err = errno;
        handle->~bourne_channel();
        free(raw);
        errno = err;
        return nullptr;
    }

    return handle;
}

ssize_t bourne_send(bourne_channel_t *ch, const bourne_frame_t *frames,
                    uint32_t batch_size) {
    if (!ch) {
        errno = EINVAL;
        return -EINVAL;
    }
    return ch->ch.send(frames, batch_size);
}

uint32_t bourne_reserve(bourne_channel_t *ch, bourne_zc_frame_t *frames,
                        uint32_t max_count) {
    if (!ch) {
        errno = EINVAL;
        return 0;
    }
    return ch->ch.reserve(frames, max_count);
}

ssize_t bourne_commit(bourne_channel_t *ch, const bourne_zc_frame_t *frames,
                      uint32_t count) {
    if (!ch) {
        errno = EINVAL;
        return -EINVAL;
    }
    return ch->ch.commit(frames, count);
}

uint64_t bourne_csum_partial(const void *data, uint32_t len) {
    if (!data || len == 0) return 0;
    return Bourne::detail::csum_partial64(data, len);
}

uint32_t bourne_tx_prepare(bourne_channel_t *ch, uint8_t **payloads,
                           uint32_t max_count) {
    if (!ch) {
        errno = EINVAL;
        return 0;
    }
    return ch->ch.tx_prepare(payloads, max_count);
}

int bourne_tx_encode(bourne_channel_t *ch, uint32_t offset, uint32_t len,
                     uint32_t dst_ip_be, uint16_t dst_port_be,
                     uint32_t src_ip_be, uint16_t src_port_be,
                     uint32_t flags) {
    if (!ch) {
        errno = EINVAL;
        return -EINVAL;
    }
    return ch->ch.tx_encode(offset, len, dst_ip_be, dst_port_be, src_ip_be,
                            src_port_be, flags);
}

ssize_t bourne_tx_submit(bourne_channel_t *ch, uint32_t count) {
    if (!ch) {
        errno = EINVAL;
        return -EINVAL;
    }
    return ch->ch.tx_submit(count);
}

void bourne_poll(bourne_channel_t *ch) {
    if (ch) ch->ch.poll();
}

void bourne_close(bourne_channel_t *ch) {
    if (!ch) return;
    ch->ch.close();
    ch->~bourne_channel();
    free(ch);
}

uint32_t bourne_max_payload(const bourne_channel_t *ch) {
    return ch ? ch->ch.max_payload() : 0;
}

void bourne_get_stats(const bourne_channel_t *ch, bourne_stats_t *st) {
    if (!st) return;
    if (!ch) {
        memset(st, 0, sizeof(*st));
        return;
    }
    ch->ch.get_stats(st);
}

}  /* extern "C" */
