// SPDX-License-Identifier: GPL-2.0
/*
 * pool.c - Per-NIC Sidecar TX Queue Pool lifecycle & netdevice notifier
 *
 * Lazily creates one `struct bourne_dev_pool` per real underlying NIC on the
 * first channel bind, opens `K` backend hardware queues (each backed by a
 * private dummy_netdev TX NAPI pinned to a NIC-NUMA or `tx_cpus`-specified
 * sidecar CPU), handles `NETDEV_GOING_DOWN`/`UNREGISTER`/`CHANGEADDR`, and
 * tears down the pool automatically when the last channel closes.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/cpumask.h>
#include <linux/topology.h>
#include <linux/etherdevice.h>
#include <linux/if_ether.h>
#include <linux/if_vlan.h>

#include "internal.h"

static void bourne_pool_assign_cpus(struct bourne_dev_pool *pool)
{
	cpumask_var_t mask;
	int cpu, idx = 0;
	int *cpus = NULL;
	int ncpus = 0, i;

	if (!alloc_cpumask_var(&mask, GFP_KERNEL)) {
		for (i = 0; i < pool->nr_hwqs; i++)
			pool->hwqs[i].cpu = 0;
		return;
	}

	cpumask_clear(mask);
	if (bourne_tx_cpus && bourne_tx_cpus[0]) {
		if (cpulist_parse(bourne_tx_cpus, mask) == 0)
			cpumask_and(mask, mask, cpu_online_mask);
		else
			pr_warn("invalid tx_cpus='%s', falling back to NIC NUMA node\n",
				bourne_tx_cpus);
	}

	if (cpumask_empty(mask)) {
		int node = dev_to_node(&pool->dev->dev);

		if (node != NUMA_NO_NODE && node_online(node))
			cpumask_and(mask, cpumask_of_node(node),
				    cpu_online_mask);
	}

	if (cpumask_empty(mask))
		cpumask_copy(mask, cpu_online_mask);

	ncpus = cpumask_weight(mask);
	if (ncpus > 0)
		cpus = kcalloc(ncpus, sizeof(*cpus), GFP_KERNEL);

	if (cpus) {
		for_each_cpu(cpu, mask)
			cpus[idx++] = cpu;
		for (i = 0; i < pool->nr_hwqs; i++)
			pool->hwqs[i].cpu = cpus[i % idx];
		kfree(cpus);
	} else {
		int first = cpumask_first(mask);

		for (i = 0; i < pool->nr_hwqs; i++)
			pool->hwqs[i].cpu = (first < nr_cpu_ids) ? first : 0;
	}

	free_cpumask_var(mask);
}

void bourne_detach_pool_hw_locked(struct bourne_dev_pool *pool)
{
	struct bourne_ch *ch;
	u16 i;

	if (!test_and_clear_bit(BOURNE_POOL_ACTIVE, &pool->state))
		return;

	list_for_each_entry(ch, &pool->channels, pool_node) {
		clear_bit(BOURNE_CH_ACTIVE, &ch->flags);
		set_bit(BOURNE_CH_CLOSING, &ch->flags);
		wake_up_interruptible(&ch->poll_wq);
	}

	for (i = 0; i < pool->nr_hwqs; i++) {
		struct bourne_hwq *hwq = &pool->hwqs[i];
		struct bourne_ch *rch, *tmp;
		u32 j, avail_inf;
		int wait = 0;

		clear_bit(BOURNE_HWQ_ACTIVE, &hwq->state);
		smp_mb__after_atomic();

		if (cpu_online(hwq->cpu))
			smp_call_function_single(hwq->cpu, bourne_noop_csd,
						 NULL, 1);
		while (atomic_read(&hwq->csd_pending) && wait++ < 100000)
			cpu_relax();

		hrtimer_cancel(&hwq->reap_timer);
		if (hwq->napi_dev) {
			napi_disable(&hwq->napi);
			netif_napi_del(&hwq->napi);
		}

		/* Release any channels still queued on this hwq */
		spin_lock_bh(&hwq->ready_lock);
		list_for_each_entry_safe(rch, tmp, &hwq->ready_list,
					 ready_node) {
			list_del_init(&rch->ready_node);
			atomic_dec(&hwq->active_chs);
			clear_bit(BOURNE_CH_OWNED, &rch->flags);
			wake_up(&rch->close_wq);
		}
		spin_unlock_bh(&hwq->ready_lock);

		/* Close hardware queue before draining remaining inflight */
		if (hwq->hw_priv && pool->dev) {
			pool->ops->close(pool->dev, hwq->hw_priv);
			hwq->hw_priv = NULL;
		}

		/* Drain any uncompleted inflight entries back to owners */
		avail_inf = hwq->inf_prod - hwq->inf_cons;
		if (avail_inf && hwq->inflight) {
			struct bourne_ch *cur_ch = NULL;
			u32 run_cnt = 0;

			for (j = 0; j < avail_inf; j++) {
				struct bourne_inflight_entry *e =
					&hwq->inflight[(hwq->inf_cons + j) &
						       hwq->inf_mask];

				smp_store_release(
					&e->ch->tx_descs[e->slot].status,
					BOURNE_DESC_FREE);
				if (cur_ch && e->ch != cur_ch) {
					bourne_ch_account_completed(cur_ch,
								    run_cnt);
					run_cnt = 0;
				}
				cur_ch = e->ch;
				run_cnt++;
			}
			if (cur_ch && run_cnt)
				bourne_ch_account_completed(cur_ch, run_cnt);
			hwq->inf_cons = hwq->inf_prod;
			WRITE_ONCE(hwq->inflight_cnt, 0);
		}
	}

	list_for_each_entry(ch, &pool->channels, pool_node)
		bourne_unmap_ch_dma(ch);

	if (pool->dev) {
		struct net_device *d = pool->dev;

		pr_info("%s: sidecar TX pool detached (%u hwqs via %s)\n",
			d->name, pool->nr_hwqs, pool->drv->name);
		WRITE_ONCE(pool->dev, NULL);
		dev_put(d);
	}
}

void bourne_free_pool(struct bourne_dev_pool *pool)
{
	struct bourne_driver *drv = pool->drv;
	u16 i;

	for (i = 0; i < pool->nr_hwqs; i++) {
		bourne_free_dummy_netdev(pool->hwqs[i].napi_dev);
		kvfree(pool->hwqs[i].inflight);
	}
	kvfree(pool->hwqs);
	kfree(pool);

	if (drv)
		module_put(drv->owner);
}

struct bourne_dev_pool *
bourne_pool_get_or_create_locked(struct net_device *dev, int *err_out)
{
	struct bourne_dev_pool *pool;
	struct bourne_driver *drv;
	u32 target, qid;
	u16 opened = 0, i;
	int last_err = -ENOSPC;

	list_for_each_entry(pool, &bourne_pools, node) {
		if (pool->dev == dev &&
		    test_bit(BOURNE_POOL_ACTIVE, &pool->state)) {
			pool->refcnt++;
			return pool;
		}
	}

	drv = bourne_match_driver(dev);
	if (!drv) {
		*err_out = -EOPNOTSUPP;
		return NULL;
	}

	target = drv->ops->pool_size ? drv->ops->pool_size(dev) :
				       READ_ONCE(dev->real_num_tx_queues);
	if (bourne_pool_queues > 0 && target > bourne_pool_queues)
		target = bourne_pool_queues;
	if (target > BOURNE_MAX_POOL_QUEUES)
		target = BOURNE_MAX_POOL_QUEUES;
	if (!target) {
		module_put(drv->owner);
		*err_out = -ENOSPC;
		return NULL;
	}

	pool = kzalloc(sizeof(*pool), GFP_KERNEL);
	if (!pool) {
		module_put(drv->owner);
		*err_out = -ENOMEM;
		return NULL;
	}

	INIT_LIST_HEAD(&pool->node);
	INIT_LIST_HEAD(&pool->channels);
	dev_hold(dev);
	pool->dev = dev;
	pool->drv = drv;
	pool->ops = drv->ops;
	pool->refcnt = 1;

	pool->hwqs = kvcalloc(target, sizeof(*pool->hwqs), GFP_KERNEL);
	if (!pool->hwqs) {
		dev_put(dev);
		kfree(pool);
		module_put(drv->owner);
		*err_out = -ENOMEM;
		return NULL;
	}

	for (qid = 0; qid < target; qid++) {
		struct bourne_hwq *hwq = &pool->hwqs[opened];
		void *hw_priv = NULL;
		int err;

		memset(&hwq->cfg, 0, sizeof(hwq->cfg));
		hwq->cfg.hw_mtu = READ_ONCE(dev->mtu) + ETH_HLEN + VLAN_HLEN;
		hwq->cfg.min_pkt_len = ETH_HLEN;

		err = drv->ops->open(dev, (u16)qid, &hwq->cfg, &hw_priv);
		if (err == -EBUSY) {
			last_err = err;
			continue;
		}
		if (err == -ENOSPC) {
			last_err = err;
			break;
		}
		if (err) {
			last_err = err;
			if (opened == 0)
				goto err_cleanup;
			break;
		}

		if (!hwq->cfg.hw_mtu)
			hwq->cfg.hw_mtu =
				READ_ONCE(dev->mtu) + ETH_HLEN + VLAN_HLEN;
		if (!hwq->cfg.min_pkt_len)
			hwq->cfg.min_pkt_len = ETH_HLEN;

		if (hwq->cfg.shared_txq_lock) {
			if (hwq->cfg.shared_txq_idx >= dev->num_tx_queues) {
				drv->ops->close(dev, hw_priv);
				last_err = -EINVAL;
				goto err_cleanup;
			}
			hwq->shared_txq =
				netdev_get_tx_queue(dev,
						    hwq->cfg.shared_txq_idx);
		}

		hwq->napi_dev = bourne_alloc_dummy_netdev();
		hwq->inflight = kvcalloc(BOURNE_HWQ_INF_CAP,
					 sizeof(*hwq->inflight), GFP_KERNEL);
		if (!hwq->napi_dev || !hwq->inflight) {
			drv->ops->close(dev, hw_priv);
			bourne_free_dummy_netdev(hwq->napi_dev);
			hwq->napi_dev = NULL;
			kvfree(hwq->inflight);
			hwq->inflight = NULL;
			last_err = -ENOMEM;
			goto err_cleanup;
		}

		hwq->pool = pool;
		hwq->ops = drv->ops;
		hwq->hw_priv = hw_priv;
		hwq->pool_idx = opened;
		hwq->hw_qid = (u16)qid;
		hwq->inf_mask = BOURNE_HWQ_INF_CAP - 1;
		spin_lock_init(&hwq->ready_lock);
		INIT_LIST_HEAD(&hwq->ready_list);
		atomic_set(&hwq->active_chs, 0);
		atomic_set(&hwq->csd_pending, 0);
		bourne_init_csd(&hwq->csd, bourne_hwq_csd_fn, hwq);
		bourne_hrtimer_setup(&hwq->reap_timer,
				     bourne_hwq_reap_timer_fn,
				     CLOCK_MONOTONIC,
				     HRTIMER_MODE_REL_PINNED);

		if (opened == 0) {
			pool->base_cfg = hwq->cfg;
		} else {
			if (hwq->cfg.need_pkt_va)
				pool->base_cfg.need_pkt_va = true;
			if (hwq->cfg.min_pkt_len > pool->base_cfg.min_pkt_len)
				pool->base_cfg.min_pkt_len =
					hwq->cfg.min_pkt_len;
			if (hwq->cfg.hw_mtu < pool->base_cfg.hw_mtu)
				pool->base_cfg.hw_mtu = hwq->cfg.hw_mtu;
		}

		opened++;
	}

	if (!opened)
		goto err_cleanup;

	pool->nr_hwqs = opened;
	pool->need_dma_sync = bourne_dev_needs_dma_sync(pool->base_cfg.dma_dev,
							pool->base_cfg.pdev);
	bourne_pool_assign_cpus(pool);

	for (i = 0; i < pool->nr_hwqs; i++) {
		struct bourne_hwq *hwq = &pool->hwqs[i];

		bourne_napi_add_tx(hwq->napi_dev, &hwq->napi,
				   bourne_hwq_napi_poll);
		set_bit(BOURNE_HWQ_ACTIVE, &hwq->state);
		napi_enable(&hwq->napi);
	}

	set_bit(BOURNE_POOL_ACTIVE, &pool->state);
	list_add_tail(&pool->node, &bourne_pools);

	pr_info("%s: sidecar TX pool ready via %s (hwqs=%u, map=%s, dma_sync=%s, mode=%s, cpu0=%d..cpu%u=%d)\n",
		dev->name, drv->name, pool->nr_hwqs,
		pool->base_cfg.dma_dev ? "dma" : "phys",
		pool->need_dma_sync ? "on" : "off",
		pool->base_cfg.shared_txq_lock ? "shared-txq-lock" : "dedicated-hwq",
		pool->hwqs[0].cpu, pool->nr_hwqs - 1,
		pool->hwqs[pool->nr_hwqs - 1].cpu);
	return pool;

err_cleanup:
	for (i = 0; i < opened; i++) {
		struct bourne_hwq *hwq = &pool->hwqs[i];

		if (hwq->hw_priv)
			drv->ops->close(dev, hwq->hw_priv);
		bourne_free_dummy_netdev(hwq->napi_dev);
		kvfree(hwq->inflight);
	}
	kvfree(pool->hwqs);
	dev_put(dev);
	kfree(pool);
	module_put(drv->owner);
	*err_out = last_err;
	return NULL;
}

static int bourne_netdev_event(struct notifier_block *nb, unsigned long event,
			       void *ptr)
{
	struct net_device *ndev = netdev_notifier_info_to_dev(ptr);
	struct bourne_dev_pool *pool;
	struct bourne_ch *ch;

	if (event != NETDEV_UNREGISTER && event != NETDEV_GOING_DOWN &&
	    event != NETDEV_CHANGEADDR)
		return NOTIFY_DONE;

	mutex_lock(&bourne_ctx_lock);
	list_for_each_entry(pool, &bourne_pools, node) {
		if (event == NETDEV_CHANGEADDR) {
			list_for_each_entry(ch, &pool->channels, pool_node) {
				if (ch->upper_dev == ndev &&
				    ch->enforce_src_mac)
					ether_addr_copy(ch->src_mac,
							ndev->dev_addr);
			}
			continue;
		}

		if (pool->dev == ndev) {
			bourne_detach_pool_hw_locked(pool);
			continue;
		}

		list_for_each_entry(ch, &pool->channels, pool_node) {
			if (ch->upper_dev == ndev) {
				clear_bit(BOURNE_CH_ACTIVE, &ch->flags);
				set_bit(BOURNE_CH_CLOSING, &ch->flags);
				wake_up_interruptible(&ch->poll_wq);
			}
		}
	}
	mutex_unlock(&bourne_ctx_lock);

	return NOTIFY_DONE;
}

struct notifier_block bourne_netdev_nb = {
	.notifier_call = bourne_netdev_event,
};
