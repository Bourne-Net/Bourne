// SPDX-License-Identifier: GPL-2.0
/*
 * datapath.c - Zero-skb Single-Ring Sidecar TX NAPI, CSD IPI wakeup,
 *              dynamic M:K steering & lock-free in-place completion (`bourne.ko`)
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/mm.h>
#include <linux/prefetch.h>
#include <linux/ktime.h>
#include <linux/etherdevice.h>

#include "internal.h"

/* ------------------------------------------------------------------------
 * Sidecar TX NAPI scheduling (CPU-pinned CSD IPI + pinned reap hrtimer)
 * --------------------------------------------------------------------- */
void bourne_hwq_csd_fn(void *info)
{
	struct bourne_hwq *hwq = info;

	if (likely(test_bit(BOURNE_HWQ_ACTIVE, &hwq->state)))
		napi_schedule_irqoff(&hwq->napi);
	smp_mb__before_atomic();
	atomic_set(&hwq->csd_pending, 0);
}

void bourne_schedule_hwq(struct bourne_hwq *hwq)
{
	int target_cpu, cur_cpu;

	if (unlikely(!test_bit(BOURNE_HWQ_ACTIVE, &hwq->state)))
		return;

	target_cpu = READ_ONCE(hwq->cpu);
	cur_cpu = get_cpu();

	if (target_cpu == cur_cpu || !cpu_online(target_cpu)) {
		put_cpu();
		local_bh_disable();
		if (!napi_if_scheduled_mark_missed(&hwq->napi))
			napi_schedule(&hwq->napi);
		local_bh_enable();
		return;
	}

	if (!napi_if_scheduled_mark_missed(&hwq->napi) &&
	    atomic_cmpxchg(&hwq->csd_pending, 0, 1) == 0) {
		if (smp_call_function_single_async(target_cpu, &hwq->csd)) {
			atomic_set(&hwq->csd_pending, 0);
			put_cpu();
			local_bh_disable();
			napi_schedule(&hwq->napi);
			local_bh_enable();
			return;
		}
	}

	put_cpu();
}

enum hrtimer_restart bourne_hwq_reap_timer_fn(struct hrtimer *timer)
{
	struct bourne_hwq *hwq = container_of(timer, struct bourne_hwq,
					      reap_timer);

	if (likely(test_bit(BOURNE_HWQ_ACTIVE, &hwq->state)))
		napi_schedule_irqoff(&hwq->napi);
	return HRTIMER_NORESTART;
}

void bourne_noop_csd(void *info)
{
	(void)info;
}

/* ------------------------------------------------------------------------
 * Dynamic M:K channel-to-hwq steering & lock-free completion accounting
 * --------------------------------------------------------------------- */
static inline u32 bourne_hwq_load(const struct bourne_hwq *hwq)
{
	u32 inf = READ_ONCE(hwq->inflight_cnt);
	u32 chs = (u32)atomic_read(&hwq->active_chs);
	u32 cong = READ_ONCE(hwq->congested) ? 4096U : 0U;

	return inf + (chs << 8) + cong;
}

/*
 * Selects a destination hwq for `ch`:
 *   - `exclude_idx < 0` (wakeup from idle): keep sticky `ch->last_hwq` when
 *     uncongested to preserve flow order & cache locality; otherwise choose
 *     the least-loaded hwq (full scan for K <= 8, Power-of-Two Choices for K > 8).
 *   - `exclude_idx >= 0` (live migration on congestion): returns an alternative
 *     hwq only when it is uncongested and meaningfully lighter than `exclude_idx`.
 */
struct bourne_hwq *bourne_pick_hwq(struct bourne_dev_pool *pool,
				   struct bourne_ch *ch, int exclude_idx)
{
	u16 nr = pool->nr_hwqs;
	u16 sticky;
	struct bourne_hwq *best = NULL;
	u32 best_load = U32_MAX;

	if (unlikely(!nr))
		return NULL;
	if (nr == 1)
		return (exclude_idx == 0) ? NULL : &pool->hwqs[0];

	sticky = READ_ONCE(ch->last_hwq) % nr;
	if (exclude_idx < 0) {
		struct bourne_hwq *q0 = &pool->hwqs[sticky];

		if (test_bit(BOURNE_HWQ_ACTIVE, &q0->state) &&
		    !READ_ONCE(q0->congested) &&
		    atomic_read(&q0->active_chs) == 0 &&
		    READ_ONCE(q0->inflight_cnt) < BOURNE_STICKY_INFLIGHT_LIMIT)
			return q0;
	}

	if (nr <= 8) {
		u16 i;

		for (i = 0; i < nr; i++) {
			struct bourne_hwq *q = &pool->hwqs[i];
			u32 load;

			if ((int)i == exclude_idx ||
			    !test_bit(BOURNE_HWQ_ACTIVE, &q->state))
				continue;
			load = bourne_hwq_load(q);
			if (load < best_load) {
				best_load = load;
				best = q;
			}
		}
	} else {
		u32 r = (u32)atomic_inc_return(&pool->rr_cursor);
		u16 cand[3];
		int ncand = 0, i;

		cand[ncand++] = (u16)(r % nr);
		cand[ncand++] = (u16)((r + (nr >> 1) + 1) % nr);
		if (exclude_idx < 0)
			cand[ncand++] = sticky;

		for (i = 0; i < ncand; i++) {
			struct bourne_hwq *q = &pool->hwqs[cand[i]];
			u32 load;

			if ((int)cand[i] == exclude_idx ||
			    !test_bit(BOURNE_HWQ_ACTIVE, &q->state))
				continue;
			load = bourne_hwq_load(q);
			if (load < best_load) {
				best_load = load;
				best = q;
			}
		}
	}

	if (exclude_idx >= 0 && best) {
		u32 cur_load = bourne_hwq_load(&pool->hwqs[exclude_idx]);

		if (READ_ONCE(best->congested) ||
		    best_load + BOURNE_MIGRATE_HYSTERESIS >= cur_load)
			return NULL;
	}

	return best;
}

void bourne_enqueue_ch_to_hwq(struct bourne_hwq *hwq, struct bourne_ch *ch)
{
	WRITE_ONCE(ch->last_hwq, hwq->pool_idx);
	spin_lock_bh(&hwq->ready_lock);
	if (unlikely(!test_bit(BOURNE_HWQ_ACTIVE, &hwq->state) ||
		     test_bit(BOURNE_CH_CLOSING, &ch->flags))) {
		spin_unlock_bh(&hwq->ready_lock);
		smp_mb__before_atomic();
		clear_bit(BOURNE_CH_OWNED, &ch->flags);
		smp_mb__after_atomic();
		wake_up(&ch->close_wq);
		return;
	}
	list_add_tail(&ch->ready_node, &hwq->ready_list);
	atomic_inc(&hwq->active_chs);
	spin_unlock_bh(&hwq->ready_lock);
	bourne_schedule_hwq(hwq);
}

void bourne_ch_account_completed(struct bourne_ch *ch, u32 count)
{
	if (!count)
		return;

	if (unlikely(wq_has_sleeper(&ch->poll_wq)))
		wake_up_interruptible(&ch->poll_wq);

	if (atomic_sub_and_test((int)count, &ch->inflight_cnt) &&
	    unlikely(test_bit(BOURNE_CH_CLOSING, &ch->flags)))
		wake_up(&ch->close_wq);
}

/* ------------------------------------------------------------------------
 * Per-HWQ Sidecar TX NAPI poll loop (zero sk_buff, zero comp_lock)
 * --------------------------------------------------------------------- */
static inline u32 bourne_hwq_avail_room(struct bourne_hwq *hwq)
{
	u32 hw_room = hwq->ops->tx_room(hwq->hw_priv);
	u32 inf_used = hwq->inf_prod - hwq->inf_cons;
	u32 inf_room = (hwq->inf_mask + 1) - inf_used;

	if (hw_room <= hwq->cfg.tx_reserve)
		return 0;
	return min_t(u32, hw_room - hwq->cfg.tx_reserve, inf_room);
}

static inline u64 bourne_reap_delay_ns(bool has_ready)
{
	u64 ns = READ_ONCE(bourne_reap_ns);

	if (unlikely(ns < 1000ULL))
		ns = 1000ULL;
	if (has_ready && ns > BOURNE_REAP_BUSY_NS)
		ns = BOURNE_REAP_BUSY_NS;
	return ns;
}

static u32 bourne_hwq_do_reap(struct bourne_hwq *hwq)
{
	u32 done = hwq->ops->reap(hwq->hw_priv);
	u32 avail_inf = hwq->inf_prod - hwq->inf_cons;
	struct bourne_ch *cur_ch = NULL;
	u32 run_cnt = 0, i;

	if (unlikely(done > avail_inf))
		done = avail_inf;
	if (!done)
		return 0;

	for (i = 0; i < done; i++) {
		struct bourne_inflight_entry *e =
			&hwq->inflight[(hwq->inf_cons + i) & hwq->inf_mask];

		/*
		 * Lock-free in-place completion: userspace never reuses a slot
		 * while status == READY, so concurrent hwqs write disjoint slots.
		 */
		smp_store_release(&e->ch->tx_descs[e->slot].status,
				  BOURNE_DESC_FREE);

		if (cur_ch && e->ch != cur_ch) {
			bourne_ch_account_completed(cur_ch, run_cnt);
			run_cnt = 0;
		}
		cur_ch = e->ch;
		run_cnt++;
	}
	if (cur_ch && run_cnt)
		bourne_ch_account_completed(cur_ch, run_cnt);

	hwq->inf_cons += done;
	WRITE_ONCE(hwq->inflight_cnt, hwq->inf_prod - hwq->inf_cons);
	return done;
}

/*
 * Drains at most one batch (`max_pkts <= BOURNE_BATCH_SIZE`) from `ch` into
 * `hwq`. Returns total descriptors consumed from `ch->tx_ring` so the NAPI
 * budget always makes forward progress.
 */
static u32 bourne_drain_ch_one_batch(struct bourne_hwq *hwq,
				     struct bourne_ch *ch, u32 max_pkts,
				     bool *ch_empty, bool *hw_full)
{
	struct bourne_dev_pool *pool = hwq->pool;
	const struct bourne_ops *ops = hwq->ops;
	void *hw = hwq->hw_priv;
	bool enforce_mac = READ_ONCE(ch->enforce_src_mac);
	bool need_va = hwq->cfg.need_pkt_va || enforce_mac;
	bool need_sync = pool->need_dma_sync;
	u64 umem_len = ch->umem_len;
	u32 hw_mtu = hwq->cfg.hw_mtu;
	u16 min_len = hwq->cfg.min_pkt_len;
	u32 mask = ch->ring_mask;
	u32 prod = smp_load_acquire(&ch->rings->tx_prod);
	u32 cons = ch->tx_cons_cached;
	u32 avail = prod - cons;
	u32 nb_pkts, i, pf_init, valid_cnt = 0, sent = 0;

	if (!avail) {
		*ch_empty = true;
		return 0;
	}
	if (unlikely(avail > ch->ring_entries)) {
		ch->tx_cons_cached = prod;
		smp_store_release(&ch->rings->tx_cons, prod);
		*ch_empty = true;
		return 0;
	}

	nb_pkts = min_t(u32, avail, max_pkts);

	if (need_va) {
		pf_init = min_t(u32, nb_pkts, BOURNE_PREFETCH_STRIDE);
		for (i = 0; i < pf_init; i++) {
			u64 a = ch->tx_descs[(cons + i) & mask].addr;

			if (likely(a < umem_len)) {
				struct page *pg = ch->pgs[a >> PAGE_SHIFT];

				prefetch((u8 *)page_address(pg) +
					 (a & ~PAGE_MASK));
			}
		}
	}

	for (i = 0; i < nb_pkts; i++) {
		u32 slot = (cons + i) & mask;
		struct bourne_tx_desc *d = &ch->tx_descs[slot];
		u64 addr = d->addr;
		u32 len = d->len;
		u32 status = READ_ONCE(d->status);
		u64 start_pg, end_pg;
		struct bourne_pkt *pkt;
		u8 *va = NULL;

		if (unlikely(status != BOURNE_DESC_READY || len < min_len ||
			     len > hw_mtu || addr >= umem_len ||
			     len > umem_len - addr)) {
			ch->drop_err++;
			smp_store_release(&d->status, BOURNE_DESC_FREE);
			continue;
		}

		start_pg = addr >> PAGE_SHIFT;
		end_pg = (addr + len - 1) >> PAGE_SHIFT;
		if (unlikely(start_pg != end_pg &&
			     (end_pg != start_pg + 1 ||
			      !ch->contig_next[start_pg]))) {
			ch->drop_err++;
			smp_store_release(&d->status, BOURNE_DESC_FREE);
			continue;
		}

		if (need_va && likely(i + BOURNE_PREFETCH_STRIDE < nb_pkts)) {
			u64 pa = ch->tx_descs[
				(cons + i + BOURNE_PREFETCH_STRIDE) &
				mask].addr;
			if (likely(pa < umem_len)) {
				struct page *pg = ch->pgs[pa >> PAGE_SHIFT];

				prefetch((u8 *)page_address(pg) +
					 (pa & ~PAGE_MASK));
			}
		}

		if (need_va)
			va = (u8 *)page_address(ch->pgs[start_pg]) +
			     (u32)(addr & ~PAGE_MASK);

		/* Multi-tenant macvlan isolation: reject spoofed src MAC */
		if (enforce_mac &&
		    unlikely(!ether_addr_equal_64bits(va + ETH_ALEN,
						      ch->src_mac))) {
			ch->drop_err++;
			smp_store_release(&d->status, BOURNE_DESC_FREE);
			continue;
		}

		pkt = &hwq->batch[valid_cnt];
		pkt->page = ch->pgs[start_pg];
		pkt->page_off = (u32)(addr & ~PAGE_MASK);
		pkt->dma = ch->dma_addrs[start_pg] + pkt->page_off;
		if (unlikely(need_sync))
			dma_sync_single_for_device(pool->base_cfg.dma_dev,
						   pkt->dma, len,
						   DMA_TO_DEVICE);
		pkt->va = va;
		pkt->len = len;

		hwq->batch_slots[valid_cnt] = slot;
		valid_cnt++;
	}

	ch->tx_cons_cached = cons + nb_pkts;
	smp_store_release(&ch->rings->tx_cons, ch->tx_cons_cached);

	if (valid_cnt) {
		u32 k;

		sent = ops->xmit_batch(hw, hwq->batch, valid_cnt);
		if (likely(sent)) {
			atomic_add((int)sent, &ch->inflight_cnt);
			for (k = 0; k < sent; k++) {
				struct bourne_inflight_entry *e =
					&hwq->inflight[hwq->inf_prod &
						       hwq->inf_mask];
				e->ch = ch;
				e->slot = hwq->batch_slots[k];
				hwq->inf_prod++;
			}
			WRITE_ONCE(hwq->inflight_cnt,
				   hwq->inf_prod - hwq->inf_cons);
			hwq->fast_xmit += sent;
			ch->fast_xmit += sent;
		}
		if (unlikely(sent < valid_cnt)) {
			*hw_full = true;
			for (k = sent; k < valid_cnt; k++)
				smp_store_release(
					&ch->tx_descs[hwq->batch_slots[k]].status,
					BOURNE_DESC_FREE);
		}
	}

	*ch_empty = (nb_pkts == avail);
	return nb_pkts;
}

static void bourne_hwq_migrate_ready(struct bourne_hwq *hwq)
{
	struct bourne_dev_pool *pool = hwq->pool;
	LIST_HEAD(local);
	struct bourne_ch *ch, *tmp;

	if (pool->nr_hwqs <= 1)
		return;

	spin_lock(&hwq->ready_lock);
	list_splice_init(&hwq->ready_list, &local);
	spin_unlock(&hwq->ready_lock);

	list_for_each_entry_safe(ch, tmp, &local, ready_node) {
		struct bourne_hwq *alt =
			bourne_pick_hwq(pool, ch, hwq->pool_idx);

		if (alt) {
			list_del_init(&ch->ready_node);
			atomic_dec(&hwq->active_chs);
			hwq->migrations++;
			bourne_enqueue_ch_to_hwq(alt, ch);
		}
	}

	if (!list_empty(&local)) {
		spin_lock(&hwq->ready_lock);
		list_splice_tail_init(&local, &hwq->ready_list);
		spin_unlock(&hwq->ready_lock);
	}
}

int bourne_hwq_napi_poll(struct napi_struct *napi, int budget)
{
	struct bourne_hwq *hwq = container_of(napi, struct bourne_hwq, napi);
	struct bourne_dev_pool *pool = hwq->pool;
	const struct bourne_ops *ops = hwq->ops;
	void *hw = hwq->hw_priv;
	bool shared = hwq->cfg.shared_txq_lock && hwq->shared_txq;
	bool locked = false;
	bool hw_full = false, has_ready, has_room, inflight;
	u32 rem_budget = BOURNE_TX_WORK_LIMIT;
	LIST_HEAD(requeue_list);
	int ret = 0;

	if (unlikely(!test_bit(BOURNE_HWQ_ACTIVE, &hwq->state) || !hw ||
		     budget <= 0)) {
		napi_complete(napi);
		return 0;
	}

	if (shared) {
		if (pool->nr_hwqs > 1) {
			if (!__netif_tx_trylock(hwq->shared_txq)) {
				WRITE_ONCE(hwq->congested, 1);
				bourne_hwq_migrate_ready(hwq);
				spin_lock(&hwq->ready_lock);
				has_ready = !list_empty(&hwq->ready_list);
				spin_unlock(&hwq->ready_lock);
				if (napi_complete_done(napi, 0) &&
				    (has_ready || READ_ONCE(hwq->inflight_cnt)))
					hrtimer_start(
						&hwq->reap_timer,
						ns_to_ktime(bourne_reap_delay_ns(has_ready)),
						HRTIMER_MODE_REL_PINNED);
				return 0;
			}
		} else {
			__netif_tx_lock(hwq->shared_txq,
					raw_smp_processor_id());
		}
		locked = true;
	}

	bourne_hwq_do_reap(hwq);

	while (rem_budget > 0) {
		struct bourne_ch *ch;
		u32 room, consumed;
		bool ch_empty = false;

		spin_lock(&hwq->ready_lock);
		if (list_empty(&hwq->ready_list)) {
			if (list_empty(&requeue_list) || hw_full) {
				spin_unlock(&hwq->ready_lock);
				break;
			}
			list_splice_tail_init(&requeue_list, &hwq->ready_list);
		}
		ch = list_first_entry(&hwq->ready_list, struct bourne_ch,
				      ready_node);
		list_del_init(&ch->ready_node);
		spin_unlock(&hwq->ready_lock);

		if (unlikely(test_bit(BOURNE_CH_CLOSING, &ch->flags) ||
			     !test_bit(BOURNE_CH_ACTIVE, &ch->flags))) {
			atomic_dec(&hwq->active_chs);
			smp_mb__before_atomic();
			clear_bit(BOURNE_CH_OWNED, &ch->flags);
			smp_mb__after_atomic();
			wake_up(&ch->close_wq);
			continue;
		}

		room = bourne_hwq_avail_room(hwq);
		if (room < BOURNE_BATCH_SIZE) {
			bourne_hwq_do_reap(hwq);
			room = bourne_hwq_avail_room(hwq);
		}
		if (!room) {
			hw_full = true;
			WRITE_ONCE(hwq->congested, 1);
			if (pool->nr_hwqs > 1) {
				struct bourne_hwq *alt =
					bourne_pick_hwq(pool, ch,
							hwq->pool_idx);
				if (alt) {
					atomic_dec(&hwq->active_chs);
					hwq->migrations++;
					bourne_enqueue_ch_to_hwq(alt, ch);
					continue;
				}
			}
			list_add_tail(&ch->ready_node, &requeue_list);
			break;
		}

		consumed = bourne_drain_ch_one_batch(
			hwq, ch,
			min_t(u32, room,
			      min_t(u32, rem_budget, BOURNE_BATCH_SIZE)),
			&ch_empty, &hw_full);
		rem_budget -= consumed;

		/* Stream completed UMEM slots back to workers mid-burst */
		if (hwq->inflight_cnt >= BOURNE_BATCH_SIZE || hw_full)
			bourne_hwq_do_reap(hwq);

		if (!ch_empty) {
			if (hw_full && pool->nr_hwqs > 1) {
				struct bourne_hwq *alt =
					bourne_pick_hwq(pool, ch,
							hwq->pool_idx);
				if (alt) {
					atomic_dec(&hwq->active_chs);
					hwq->migrations++;
					bourne_enqueue_ch_to_hwq(alt, ch);
					continue;
				}
			}
			list_add_tail(&ch->ready_node, &requeue_list);
			if (hw_full)
				break;
			continue;
		}

		/*
		 * Channel drained: Dekker barrier handshake to release CH_OWNED
		 * without missing a concurrent worker push / sendmsg kick.
		 */
		WRITE_ONCE(ch->rings->tx_flags, BOURNE_RING_FLAG_NEED_WAKEUP);
		clear_bit(BOURNE_CH_KICKED, &ch->flags);
		smp_mb();
		if (READ_ONCE(ch->rings->tx_prod) != ch->tx_cons_cached) {
			WRITE_ONCE(ch->rings->tx_flags, 0);
			list_add_tail(&ch->ready_node, &requeue_list);
			continue;
		}

		atomic_dec(&hwq->active_chs);
		smp_mb__before_atomic();
		clear_bit(BOURNE_CH_OWNED, &ch->flags);
		smp_mb__after_atomic();

		if (unlikely(test_bit(BOURNE_CH_CLOSING, &ch->flags))) {
			wake_up(&ch->close_wq);
			continue;
		}

		if (unlikely(test_bit(BOURNE_CH_KICKED, &ch->flags) ||
			     READ_ONCE(ch->rings->tx_prod) !=
			     ch->tx_cons_cached)) {
			if (!test_and_set_bit(BOURNE_CH_OWNED, &ch->flags)) {
				clear_bit(BOURNE_CH_KICKED, &ch->flags);
				WRITE_ONCE(ch->rings->tx_flags, 0);
				atomic_inc(&hwq->active_chs);
				list_add_tail(&ch->ready_node, &requeue_list);
			}
		}
	}

	if (!list_empty(&requeue_list)) {
		spin_lock(&hwq->ready_lock);
		list_splice_tail_init(&requeue_list, &hwq->ready_list);
		spin_unlock(&hwq->ready_lock);
	}

	bourne_hwq_do_reap(hwq);

	spin_lock(&hwq->ready_lock);
	has_ready = !list_empty(&hwq->ready_list);
	spin_unlock(&hwq->ready_lock);

	has_room = (bourne_hwq_avail_room(hwq) > 0);
	WRITE_ONCE(hwq->congested, (hw_full || !has_room) ? 1 : 0);

	if (has_ready && has_room) {
		ret = budget;
		goto out_unlock;
	}

	inflight = ops->has_inflight(hw);
	if (napi_complete_done(napi, 0) && (inflight || has_ready)) {
		hrtimer_start(&hwq->reap_timer,
			      ns_to_ktime(bourne_reap_delay_ns(has_ready)),
			      HRTIMER_MODE_REL_PINNED);
	}

out_unlock:
	if (locked)
		__netif_tx_unlock(hwq->shared_txq);
	return ret;
}
