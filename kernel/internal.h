/* SPDX-License-Identifier: GPL-2.0 */
/*
 * internal.h - Internal data structures and cross-unit declarations for
 * `bourne.ko` (shared across main.c, pool.c, datapath.c, sock.c).
 */
#ifndef _BOURNE_INTERNAL_H_
#define _BOURNE_INTERNAL_H_

#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/atomic.h>
#include <linux/wait.h>
#include <linux/hrtimer.h>
#include <linux/netdevice.h>
#include <net/inet_sock.h>

#include "bourne.h"
#include "uapi.h"
#include "kcompat.h"

#define BOURNE_TX_WORK_LIMIT		4096U
#define BOURNE_PREFETCH_STRIDE		8U
#define BOURNE_MAX_RING_ENTRIES		65536U
#define BOURNE_MIN_RING_ENTRIES		64U
#define BOURNE_MAX_UMEM_PAGES		(1U << 20)	/* Up to 4 GiB UMEM */
#define BOURNE_REAP_TIMER_NS		25000ULL	/* 25 us default reap timer */
#define BOURNE_REAP_BUSY_NS		5000ULL		/* 5 us when channels are queued */
#define BOURNE_MAX_POOL_QUEUES		64U
#define BOURNE_HWQ_INF_CAP		8192U
#define BOURNE_STICKY_INFLIGHT_LIMIT	512U
#define BOURNE_MIGRATE_HYSTERESIS	256U

enum {
	BOURNE_POOL_ACTIVE	= 0,
};

enum {
	BOURNE_HWQ_ACTIVE	= 0,
};

enum {
	BOURNE_CH_ACTIVE	= 0,
	BOURNE_CH_OWNED		= 1,
	BOURNE_CH_KICKED	= 2,
	BOURNE_CH_CLOSING	= 3,
};

struct bourne_ch;
struct bourne_dev_pool;

struct bourne_inflight_entry {
	struct bourne_ch	*ch;
	u32			slot;	/* Index inside ch->tx_descs[] */
	u32			pad;
};

struct bourne_hwq {
	struct bourne_dev_pool		*pool;
	const struct bourne_ops		*ops;
	void				*hw_priv;
	struct bourne_txq_config	cfg;
	struct netdev_queue		*shared_txq;
	u16				pool_idx;
	u16				hw_qid;
	int				cpu;

	struct net_device		*napi_dev;
	struct napi_struct		napi;
	struct hrtimer			reap_timer;
	call_single_data_t		csd;
	atomic_t			csd_pending;
	unsigned long			state;

	spinlock_t			ready_lock;
	struct list_head		ready_list;

	/* Lock-free O(1) congestion signals read by dynamic steering */
	atomic_t			active_chs;
	u32				inflight_cnt;
	u8				congested;

	/* Single-executor (owned exclusively by this hwq's TX NAPI) */
	struct bourne_inflight_entry	*inflight;
	u32				inf_mask;
	u32				inf_prod;
	u32				inf_cons;
	u64				fast_xmit;
	u64				migrations;

	u32				batch_slots[BOURNE_BATCH_SIZE];
	struct bourne_pkt		batch[BOURNE_BATCH_SIZE];
} ____cacheline_aligned_in_smp;

struct bourne_dev_pool {
	struct list_head		node;
	struct net_device		*dev;		/* Real NIC netdev */
	struct bourne_driver		*drv;
	const struct bourne_ops		*ops;
	struct bourne_txq_config	base_cfg;
	bool				need_dma_sync;
	unsigned long			state;
	u32				refcnt;
	u16				nr_hwqs;
	struct bourne_hwq		*hwqs;
	struct list_head		channels;
	atomic_t			rr_cursor;
};

struct bourne_ch {
	struct list_head		pool_node;
	struct list_head		ready_node;
	struct bourne_dev_pool		*pool;
	struct net_device		*upper_dev;	/* macvlan dev if any */

	unsigned long			flags;
	u16				last_hwq;
	bool				dma_mapped;
	bool				enforce_src_mac;
	u8				src_mac[8] __aligned(2);

	/* Pinned UMEM pages & per-page DMA / physical addresses */
	u64				umem_len;
	u32				npgs;
	struct page			**pgs;
	dma_addr_t			*dma_addrs;
	u8				*contig_next;

	/* Shared mmap'd single TX ring */
	size_t				mmap_len;
	u32				tx_desc_off;
	void				*rings_mem;
	struct bourne_mmap_rings	*rings;
	struct bourne_tx_desc		*tx_descs;
	u32				ring_entries;
	u32				ring_mask;
	u32				tx_cons_cached;

	atomic_t			inflight_cnt;
	wait_queue_head_t		poll_wq;
	wait_queue_head_t		close_wq;

	u64				fast_xmit;
	u64				drop_err;
};

struct bourne_sock {
	/* Must be first: af_inet.c:inet_create() initializes struct inet_sock */
	struct inet_sock		inet;
	struct mutex			setup_lock;
	struct bourne_umem_reg		umem_reg;
	bool				umem_registered;
	struct bourne_ch		*ch;
};

static inline struct bourne_sock *bourne_sk(const struct sock *sk)
{
	return (struct bourne_sock *)sk;
}

/* main.c - module parameters & driver registry */
extern unsigned int bourne_pool_queues;
extern char *bourne_tx_cpus;
extern unsigned int bourne_reap_ns;
extern struct mutex bourne_ctx_lock;
extern struct list_head bourne_pools;

struct bourne_driver *bourne_match_driver(struct net_device *dev);

/* datapath.c - sidecar TX NAPI, CSD IPI wakeup, dynamic steering & reaping */
void bourne_hwq_csd_fn(void *info);
void bourne_schedule_hwq(struct bourne_hwq *hwq);
enum hrtimer_restart bourne_hwq_reap_timer_fn(struct hrtimer *timer);
void bourne_noop_csd(void *info);
struct bourne_hwq *bourne_pick_hwq(struct bourne_dev_pool *pool,
				   struct bourne_ch *ch, int exclude_idx);
void bourne_enqueue_ch_to_hwq(struct bourne_hwq *hwq, struct bourne_ch *ch);
void bourne_ch_account_completed(struct bourne_ch *ch, u32 count);
int bourne_hwq_napi_poll(struct napi_struct *napi, int budget);

/* pool.c - per-NIC sidecar queue pool lifecycle & netdevice notifier */
struct bourne_dev_pool *
bourne_pool_get_or_create_locked(struct net_device *dev, int *err_out);
void bourne_detach_pool_hw_locked(struct bourne_dev_pool *pool);
void bourne_free_pool(struct bourne_dev_pool *pool);
extern struct notifier_block bourne_netdev_nb;

/* sock.c - AF_INET proto 253 socket protocol & per-worker channel lifecycle */
void bourne_unmap_ch_dma(struct bourne_ch *ch);
extern struct proto bourne_proto;
extern struct inet_protosw bourne_protosw;

#endif /* _BOURNE_INTERNAL_H_ */
