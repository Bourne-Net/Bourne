// SPDX-License-Identifier: GPL-2.0
/*
 * sock.c - Container-native AF_INET proto 253 socket layer & per-worker
 *          channel lifecycle (`bourne.ko`)
 *
 * Handles UMEM validation, page pinning, pool-shared DMA / guest-physical
 * mapping, transparent `macvlan` unwrapping with source MAC anti-spoofing,
 * ring `mmap()`, and `need_wakeup` `sendmsg()`/`poll()` kicks.
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/net.h>
#include <linux/socket.h>
#include <linux/in.h>
#include <linux/mm.h>
#include <linux/vmalloc.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/poll.h>
#include <linux/log2.h>
#include <linux/capability.h>
#include <linux/etherdevice.h>
#include <linux/if_macvlan.h>
#include <net/net_namespace.h>
#include <net/sock.h>
#include <net/protocol.h>

#include "internal.h"

/* ------------------------------------------------------------------------
 * Per-Channel UMEM / DMA Setup & Teardown
 * --------------------------------------------------------------------- */
void bourne_unmap_ch_dma(struct bourne_ch *ch)
{
	struct bourne_dev_pool *pool = ch->pool;
	u32 i;

	if (!ch->dma_mapped || !ch->dma_addrs)
		return;

	if (pool && pool->base_cfg.dma_dev) {
		for (i = 0; i < ch->npgs; i++) {
			if (ch->dma_addrs[i])
				dma_unmap_page_attrs(pool->base_cfg.dma_dev,
						     ch->dma_addrs[i],
						     PAGE_SIZE, DMA_TO_DEVICE,
						     pool->base_cfg.dma_attrs);
		}
	}
	ch->dma_mapped = false;
}

static int bourne_validate_umem_reg(const struct bourne_umem_reg *reg)
{
	if (reg->abi_version != BOURNE_ABI_VERSION || reg->flags != 0)
		return -EINVAL;
	if (reg->frame_size < 2048 || reg->frame_size > PAGE_SIZE ||
	    !is_power_of_2(reg->frame_size))
		return -EINVAL;
	if (reg->ring_entries < BOURNE_MIN_RING_ENTRIES ||
	    reg->ring_entries > BOURNE_MAX_RING_ENTRIES ||
	    !is_power_of_2(reg->ring_entries))
		return -EINVAL;
	if (!reg->umem_addr || !reg->umem_len ||
	    (reg->umem_addr & ~PAGE_MASK) || (reg->umem_len & ~PAGE_MASK))
		return -EINVAL;
	if ((reg->umem_len >> PAGE_SHIFT) > BOURNE_MAX_UMEM_PAGES)
		return -EINVAL;
	return 0;
}

static void bourne_destroy_ch(struct bourne_ch *ch)
{
	struct bourne_dev_pool *pool = ch->pool;
	struct bourne_dev_pool *free_pool = NULL;
	u16 i;
	int retry;

	clear_bit(BOURNE_CH_ACTIVE, &ch->flags);
	set_bit(BOURNE_CH_CLOSING, &ch->flags);
	smp_mb__after_atomic();

	/* Drain ownership and any inflight packets across all hwqs in pool */
	if (pool) {
		for (retry = 0; retry < 200; retry++) {
			if (!test_bit(BOURNE_CH_OWNED, &ch->flags) &&
			    atomic_read(&ch->inflight_cnt) == 0)
				break;

			for (i = 0; i < pool->nr_hwqs; i++) {
				if (test_bit(BOURNE_HWQ_ACTIVE,
					     &pool->hwqs[i].state))
					bourne_schedule_hwq(&pool->hwqs[i]);
			}

			wait_event_timeout(
				ch->close_wq,
				!test_bit(BOURNE_CH_OWNED, &ch->flags) &&
				atomic_read(&ch->inflight_cnt) == 0,
				msecs_to_jiffies(10));
		}
	}

	mutex_lock(&bourne_ctx_lock);
	if (!list_empty(&ch->pool_node))
		list_del_init(&ch->pool_node);
	bourne_unmap_ch_dma(ch);

	if (pool) {
		if (--pool->refcnt == 0) {
			if (!list_empty(&pool->node))
				list_del_init(&pool->node);
			bourne_detach_pool_hw_locked(pool);
			free_pool = pool;
		}
	}
	mutex_unlock(&bourne_ctx_lock);

	if (ch->upper_dev) {
		dev_put(ch->upper_dev);
		ch->upper_dev = NULL;
	}

	bourne_unpin_umem_pages(ch->pgs, ch->npgs);
	kvfree(ch->contig_next);
	kvfree(ch->dma_addrs);
	kvfree(ch->pgs);
	vfree(ch->rings_mem);
	kfree(ch);

	if (free_pool)
		bourne_free_pool(free_pool);
}

static int bourne_setup_ch(struct bourne_sock *bsk, struct net *net,
			   const struct sockaddr_bourne *sba)
{
	const struct bourne_umem_reg *reg = &bsk->umem_reg;
	struct net_device *dev, *upper_dev = NULL;
	struct bourne_dev_pool *pool = NULL;
	struct bourne_dev_pool *free_pool = NULL;
	struct bourne_ch *ch;
	size_t tx_off, raw_rings_len;
	u32 npgs, i;
	long pinned;
	int err = 0;

	if (!ns_capable(net->user_ns, CAP_NET_RAW))
		return -EPERM;

	npgs = (u32)(reg->umem_len >> PAGE_SHIFT);

	dev = dev_get_by_index(net, (int)sba->sba_ifindex);
	if (!dev)
		return -ENODEV;

	if (netif_is_macvlan(dev)) {
		struct net_device *real = macvlan_dev_real_dev(dev);

		if (!real) {
			dev_put(dev);
			return -ENODEV;
		}
		dev_hold(real);
		upper_dev = dev;
		dev = real;
	}

	ch = kzalloc(sizeof(*ch), GFP_KERNEL);
	if (!ch) {
		err = -ENOMEM;
		goto err_put_devs;
	}

	INIT_LIST_HEAD(&ch->pool_node);
	INIT_LIST_HEAD(&ch->ready_node);
	atomic_set(&ch->inflight_cnt, 0);
	init_waitqueue_head(&ch->poll_wq);
	init_waitqueue_head(&ch->close_wq);

	ch->upper_dev = upper_dev;
	if (upper_dev) {
		ether_addr_copy(ch->src_mac, upper_dev->dev_addr);
		ch->enforce_src_mac = true;
	}
	ch->umem_len = reg->umem_len;
	ch->npgs = npgs;
	ch->ring_entries = reg->ring_entries;
	ch->ring_mask = reg->ring_entries - 1;

	tx_off = ALIGN(sizeof(struct bourne_mmap_rings), 64);
	raw_rings_len = tx_off + (size_t)reg->ring_entries *
				 sizeof(struct bourne_tx_desc);
	ch->mmap_len = PAGE_ALIGN(raw_rings_len);
	ch->tx_desc_off = (u32)tx_off;

	ch->rings_mem = vmalloc_user(ch->mmap_len);
	ch->pgs = kvcalloc(npgs, sizeof(*ch->pgs), GFP_KERNEL);
	ch->dma_addrs = kvcalloc(npgs, sizeof(*ch->dma_addrs), GFP_KERNEL);
	ch->contig_next = kvcalloc(npgs, sizeof(*ch->contig_next), GFP_KERNEL);
	if (!ch->rings_mem || !ch->pgs || !ch->dma_addrs || !ch->contig_next) {
		err = -ENOMEM;
		goto err_free_mem;
	}

	pinned = bourne_pin_umem_pages((unsigned long)reg->umem_addr, npgs,
				       ch->pgs);
	if (pinned != (long)npgs) {
		if (pinned > 0)
			bourne_unpin_umem_pages(ch->pgs, (u32)pinned);
		err = (pinned < 0) ? (int)pinned : -EFAULT;
		goto err_free_mem;
	}

	mutex_lock(&bourne_ctx_lock);
	pool = bourne_pool_get_or_create_locked(dev, &err);
	if (!pool) {
		mutex_unlock(&bourne_ctx_lock);
		goto err_unpin;
	}
	ch->pool = pool;

	for (i = 0; i < npgs; i++) {
		if (pool->base_cfg.dma_dev) {
			dma_addr_t d = dma_map_page_attrs(
				pool->base_cfg.dma_dev, ch->pgs[i], 0,
				PAGE_SIZE, DMA_TO_DEVICE,
				pool->base_cfg.dma_attrs);
			if (dma_mapping_error(pool->base_cfg.dma_dev, d)) {
				while (i--)
					dma_unmap_page_attrs(
						pool->base_cfg.dma_dev,
						ch->dma_addrs[i], PAGE_SIZE,
						DMA_TO_DEVICE,
						pool->base_cfg.dma_attrs);
				err = -ENOMEM;
				goto err_put_pool_locked;
			}
			ch->dma_addrs[i] = d;
		} else {
			ch->dma_addrs[i] = page_to_phys(ch->pgs[i]);
		}
	}
	for (i = 0; i + 1 < npgs; i++) {
		if (ch->dma_addrs[i] + PAGE_SIZE == ch->dma_addrs[i + 1] &&
		    page_to_phys(ch->pgs[i]) + PAGE_SIZE ==
		    page_to_phys(ch->pgs[i + 1]))
			ch->contig_next[i] = 1;
	}
	ch->dma_mapped = true;

	ch->rings = ch->rings_mem;
	ch->tx_descs = (void *)((u8 *)ch->rings_mem + tx_off);
	ch->rings->tx_flags = BOURNE_RING_FLAG_NEED_WAKEUP;

	if (sba->sba_queue_id != BOURNE_QUEUE_AUTO)
		ch->last_hwq = (u16)(sba->sba_queue_id % pool->nr_hwqs);
	else
		ch->last_hwq = (u16)((u32)atomic_inc_return(&pool->rr_cursor) %
				     pool->nr_hwqs);

	set_bit(BOURNE_CH_ACTIVE, &ch->flags);
	list_add_tail(&ch->pool_node, &pool->channels);
	mutex_unlock(&bourne_ctx_lock);

	/* Real dev reference is now held by `pool->dev`; release lookup ref */
	dev_put(dev);

	smp_wmb();
	WRITE_ONCE(bsk->ch, ch);

	pr_info("%s%s%s: channel bound to %s sidecar pool (init_hwq=%u/%u, cpu=%d, pages=%u, ring=%u, mac_guard=%s)\n",
		upper_dev ? upper_dev->name : pool->dev->name,
		upper_dev ? "->" : "",
		upper_dev ? pool->dev->name : "",
		pool->drv->name, ch->last_hwq, pool->nr_hwqs,
		pool->hwqs[ch->last_hwq].cpu, npgs, reg->ring_entries,
		ch->enforce_src_mac ? "on" : "off");
	return 0;

err_put_pool_locked:
	if (--pool->refcnt == 0) {
		if (!list_empty(&pool->node))
			list_del_init(&pool->node);
		bourne_detach_pool_hw_locked(pool);
		free_pool = pool;
	}
	mutex_unlock(&bourne_ctx_lock);
	if (free_pool)
		bourne_free_pool(free_pool);
err_unpin:
	bourne_unpin_umem_pages(ch->pgs, npgs);
err_free_mem:
	kvfree(ch->contig_next);
	kvfree(ch->dma_addrs);
	kvfree(ch->pgs);
	vfree(ch->rings_mem);
	kfree(ch);
err_put_devs:
	if (upper_dev)
		dev_put(upper_dev);
	dev_put(dev);
	return err;
}

/* ------------------------------------------------------------------------
 * AF_INET socket protocol operations (zero /dev character device)
 * --------------------------------------------------------------------- */
static int bourne_sock_init(struct sock *sk)
{
	struct bourne_sock *bsk = bourne_sk(sk);

	mutex_init(&bsk->setup_lock);
	bsk->umem_registered = false;
	bsk->ch = NULL;
	return 0;
}

static int bourne_sock_release(struct socket *sock)
{
	struct sock *sk = sock->sk;
	struct bourne_sock *bsk;
	struct bourne_ch *ch;

	if (!sk)
		return 0;

	bsk = bourne_sk(sk);
	mutex_lock(&bsk->setup_lock);
	ch = bsk->ch;
	WRITE_ONCE(bsk->ch, NULL);
	mutex_unlock(&bsk->setup_lock);

	if (ch)
		bourne_destroy_ch(ch);

	sock_orphan(sk);
	sock->sk = NULL;
	sock_put(sk);
	return 0;
}

static int bourne_sock_setsockopt(struct socket *sock, int level, int optname,
				  bourne_sockptr_t optval, unsigned int optlen)
{
	struct bourne_sock *bsk = bourne_sk(sock->sk);
	struct bourne_umem_reg reg;
	int err;

	if (level != SOL_BOURNE)
		return -ENOPROTOOPT;

	switch (optname) {
	case BOURNE_SO_UMEM_REG:
		if (optlen != sizeof(reg))
			return -EINVAL;
		if (bourne_copy_from_sockptr(&reg, optval, sizeof(reg)))
			return -EFAULT;
		err = bourne_validate_umem_reg(&reg);
		if (err)
			return err;

		mutex_lock(&bsk->setup_lock);
		if (bsk->ch) {
			mutex_unlock(&bsk->setup_lock);
			return -EBUSY;
		}
		bsk->umem_reg = reg;
		bsk->umem_registered = true;
		mutex_unlock(&bsk->setup_lock);
		return 0;

	default:
		return -ENOPROTOOPT;
	}
}

static int bourne_sock_getsockopt(struct socket *sock, int level, int optname,
				  char __user *optval, int __user *optlen)
{
	struct bourne_sock *bsk = bourne_sk(sock->sk);
	struct bourne_ch *ch;
	struct bourne_ring_info info;
	int len;

	if (level != SOL_BOURNE)
		return -ENOPROTOOPT;

	if (get_user(len, optlen))
		return -EFAULT;
	if (len < 0)
		return -EINVAL;

	switch (optname) {
	case BOURNE_SO_RING_INFO:
		ch = READ_ONCE(bsk->ch);
		if (!ch || !ch->pool)
			return -EINVAL;

		memset(&info, 0, sizeof(info));
		info.mmap_len = ch->mmap_len;
		info.tx_desc_off = ch->tx_desc_off;
		info.queue_id = READ_ONCE(ch->last_hwq);
		info.pool_queues = ch->pool->nr_hwqs;

		len = min_t(int, len, sizeof(info));
		if (put_user(len, optlen))
			return -EFAULT;
		if (copy_to_user(optval, &info, len))
			return -EFAULT;
		return 0;

	default:
		return -ENOPROTOOPT;
	}
}

static int bourne_sock_bind(struct socket *sock, bourne_sockaddr_t *myaddr,
			    int sockaddr_len)
{
	struct sock *sk = sock->sk;
	struct bourne_sock *bsk = bourne_sk(sk);
	struct sockaddr_bourne sba;
	int err;

	if (sockaddr_len < (int)sizeof(sba))
		return -EINVAL;

	memcpy(&sba, myaddr, sizeof(sba));
	if (sba.sba_family != AF_INET || sba.sba_flags != 0 ||
	    sba.sba_reserved != 0)
		return -EINVAL;

	mutex_lock(&bsk->setup_lock);
	if (bsk->ch) {
		mutex_unlock(&bsk->setup_lock);
		return -EBUSY;
	}
	if (!bsk->umem_registered) {
		mutex_unlock(&bsk->setup_lock);
		return -EINVAL;
	}
	err = bourne_setup_ch(bsk, sock_net(sk), &sba);
	mutex_unlock(&bsk->setup_lock);
	return err;
}

static int bourne_sock_mmap(struct file *file, struct socket *sock,
			    struct vm_area_struct *vma)
{
	struct bourne_sock *bsk = bourne_sk(sock->sk);
	struct bourne_ch *ch = READ_ONCE(bsk->ch);
	size_t size = vma->vm_end - vma->vm_start;

	if (!ch || !ch->rings_mem)
		return -EINVAL;
	if (vma->vm_pgoff != 0 || size > ch->mmap_len)
		return -EINVAL;
	if (!(vma->vm_flags & VM_SHARED))
		return -EINVAL;

	return remap_vmalloc_range(vma, ch->rings_mem, 0);
}

static void bourne_kick_ch(struct bourne_ch *ch)
{
	struct bourne_dev_pool *pool = ch->pool;
	struct bourne_hwq *hwq;

	set_bit(BOURNE_CH_KICKED, &ch->flags);
	smp_mb__after_atomic();

	if (!test_and_set_bit(BOURNE_CH_OWNED, &ch->flags)) {
		clear_bit(BOURNE_CH_KICKED, &ch->flags);
		WRITE_ONCE(ch->rings->tx_flags, 0);

		hwq = bourne_pick_hwq(pool, ch, -1);
		if (unlikely(!hwq)) {
			clear_bit(BOURNE_CH_OWNED, &ch->flags);
			WRITE_ONCE(ch->rings->tx_flags,
				   BOURNE_RING_FLAG_NEED_WAKEUP);
			return;
		}
		bourne_enqueue_ch_to_hwq(hwq, ch);
	} else {
		u16 idx = READ_ONCE(ch->last_hwq);

		if (likely(idx < pool->nr_hwqs))
			bourne_schedule_hwq(&pool->hwqs[idx]);
	}
}

static int bourne_sock_sendmsg(struct socket *sock, struct msghdr *m,
			       size_t total_len)
{
	struct bourne_sock *bsk = bourne_sk(sock->sk);
	struct bourne_ch *ch = READ_ONCE(bsk->ch);
	struct bourne_dev_pool *pool;
	struct net_device *dev;

	if (unlikely(!ch || !test_bit(BOURNE_CH_ACTIVE, &ch->flags)))
		return -ENXIO;

	pool = ch->pool;
	if (unlikely(!pool || !test_bit(BOURNE_POOL_ACTIVE, &pool->state)))
		return -ENXIO;

	dev = READ_ONCE(pool->dev);
	if (unlikely(!dev || !netif_running(dev)))
		return -ENETDOWN;

	bourne_kick_ch(ch);
	return 0;
}

static __poll_t bourne_sock_poll(struct file *file, struct socket *sock,
				 poll_table *wait)
{
	struct bourne_sock *bsk = bourne_sk(sock->sk);
	struct bourne_ch *ch = READ_ONCE(bsk->ch);
	struct bourne_dev_pool *pool;
	struct net_device *dev;
	__poll_t mask = 0;

	if (!ch || !test_bit(BOURNE_CH_ACTIVE, &ch->flags))
		return EPOLLERR;

	poll_wait(file, &ch->poll_wq, wait);

	pool = ch->pool;
	dev = pool ? READ_ONCE(pool->dev) : NULL;
	if (!pool || !test_bit(BOURNE_POOL_ACTIVE, &pool->state) ||
	    !dev || !netif_running(dev))
		return EPOLLERR;

	if (READ_ONCE(ch->rings->tx_prod) != READ_ONCE(ch->rings->tx_cons))
		bourne_kick_ch(ch);

	if (READ_ONCE(ch->tx_descs[READ_ONCE(ch->rings->tx_prod) &
				   ch->ring_mask].status) == BOURNE_DESC_FREE)
		mask |= EPOLLOUT | EPOLLWRNORM;

	return mask;
}

static int bourne_sock_getname(struct socket *sock, struct sockaddr *uaddr,
			       int peer)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)uaddr;

	if (peer)
		return -ENOTCONN;

	memset(sin, 0, sizeof(*sin));
	sin->sin_family = AF_INET;
	return sizeof(*sin);
}

static const struct proto_ops bourne_sock_ops = {
	.family		= PF_INET,
	.owner		= THIS_MODULE,
	.release	= bourne_sock_release,
	.bind		= bourne_sock_bind,
	.connect	= sock_no_connect,
	.socketpair	= sock_no_socketpair,
	.accept		= sock_no_accept,
	.getname	= bourne_sock_getname,
	.poll		= bourne_sock_poll,
	.ioctl		= sock_no_ioctl,
	.listen		= sock_no_listen,
	.shutdown	= sock_no_shutdown,
	.setsockopt	= bourne_sock_setsockopt,
	.getsockopt	= bourne_sock_getsockopt,
	.sendmsg	= bourne_sock_sendmsg,
	.recvmsg	= sock_no_recvmsg,
	.mmap		= bourne_sock_mmap,
};

struct proto bourne_proto = {
	.name		= "BOURNE",
	.owner		= THIS_MODULE,
	.obj_size	= sizeof(struct bourne_sock),
	.init		= bourne_sock_init,
};

struct inet_protosw bourne_protosw = {
	.type		= SOCK_DGRAM,
	.protocol	= BOURNE_IPPROTO,
	.prot		= &bourne_proto,
	.ops		= &bourne_sock_ops,
	.flags		= 0,
};
