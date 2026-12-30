/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * uapi.h - Userspace-Kernel Socket ABI for Bourne single-ring zero-copy TX
 *
 * `bourne.ko` registers a standard AF_INET protocol (`BOURNE_IPPROTO`,
 * RFC 3692 experimental protocol 253) via `inet_register_protosw()`, requiring
 * ZERO character device mounts under /dev inside containers.
 *
 * Single-ring ownership protocol (no separate completion ring):
 *   - Userspace writes a frame into UMEM, fills `tx_descs[slot]` with
 *     `status = BOURNE_DESC_READY`, and advances `rings->tx_prod`.
 *   - Kernel sidecar TX NAPI consumes `[tx_cons .. tx_prod)`, submits to NIC
 *     hardware, and on hardware completion writes `status = BOURNE_DESC_FREE`
 *     in-place (lock-free even across out-of-order multi-HWQ completions).
 */
#ifndef _BOURNE_UAPI_H_
#define _BOURNE_UAPI_H_

#include <linux/types.h>

#define BOURNE_IPPROTO			253	/* RFC 3692 experimental */
#define SOL_BOURNE			253
#define BOURNE_ABI_VERSION		3U

#define BOURNE_RING_FLAG_NEED_WAKEUP	(1U << 0)
#define BOURNE_QUEUE_AUTO		0xffffffffU

/* Per-descriptor ownership state */
#define BOURNE_DESC_FREE		0U	/* Owned by userspace (reclaimed) */
#define BOURNE_DESC_READY		1U	/* Owned by kernel (pending/inflight) */

/* Socket options for SOL_BOURNE */
#define BOURNE_SO_UMEM_REG		1	/* setsockopt: struct bourne_umem_reg */
#define BOURNE_SO_RING_INFO		2	/* getsockopt: struct bourne_ring_info */

/* 16-byte single-ring TX descriptor */
struct bourne_tx_desc {
	__u64 addr;	/* Byte offset inside registered UMEM */
	__u32 len;	/* Total Ethernet frame length in bytes */
	__u32 status;	/* BOURNE_DESC_FREE (0) or BOURNE_DESC_READY (1) */
};

/*
 * Shared single-ring control block mapped via mmap(..., fd, 0).
 * Producer and consumer occupy separate 64B cachelines to avoid false sharing
 * between the worker CPU and kernel sidecar TX NAPI CPUs.
 */
struct bourne_mmap_rings {
	/* Cacheline 0: Userspace TX producer */
	__u32 tx_prod;
	__u8  pad0[60];

	/* Cacheline 1: Kernel TX consumer + wakeup state */
	__u32 tx_cons;
	__u32 tx_flags;
	__u8  pad1[56];
};

/* setsockopt(SOL_BOURNE, BOURNE_SO_UMEM_REG) payload */
struct bourne_umem_reg {
	__u32 abi_version;	/* BOURNE_ABI_VERSION */
	__u32 frame_size;	/* UMEM frame stride in bytes (4096) */
	__u32 ring_entries;	/* Power-of-two single TX ring capacity */
	__u32 flags;		/* Reserved (must be 0) */
	__u64 umem_addr;	/* Page-aligned userspace UMEM base address */
	__u64 umem_len;		/* Page-aligned total UMEM byte size */
};

/* bind() address (16 bytes, matches struct sockaddr_in size) */
struct sockaddr_bourne {
	__u16 sba_family;	/* AF_INET */
	__u16 sba_flags;	/* Reserved (must be 0) */
	__u32 sba_ifindex;	/* Target netdev ifindex (auto-unwraps macvlan) */
	__u32 sba_queue_id;	/* Preferred initial pool queue hint, or BOURNE_QUEUE_AUTO */
	__u32 sba_reserved;	/* Reserved (must be 0) */
};

/* getsockopt(SOL_BOURNE, BOURNE_SO_RING_INFO) payload */
struct bourne_ring_info {
	__u64 mmap_len;		/* Total byte length to mmap() at offset 0 */
	__u32 tx_desc_off;	/* Byte offset of struct bourne_tx_desc[] */
	__u32 queue_id;		/* Initial sticky pool queue index */
	__u32 pool_queues;	/* Total active HW queues in this NIC's sidecar pool */
	__u32 reserved;
};

#endif /* _BOURNE_UAPI_H_ */
