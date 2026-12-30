// SPDX-License-Identifier: GPL-2.0
/*
 * net/virtio_net.c - Zero-livepatch KVM/QEMU virtio_net backend (`bourne.ko`)
 *
 * Shares `vi->sq[qid]` with the kernel network stack under `__netif_tx_lock`
 * (`cfg->shared_txq_lock = true`), requiring ZERO spare queues (works on
 * 1-vCPU single-queue VMs as well as multi-queue VMs), ZERO DMA device, and
 * ZERO livepatches.
 *
 * Resolves `virtqueue_*` symbols lazily so `bourne.ko` has ZERO hard module
 * dependency on `virtio_ring.ko` even when `CONFIG_VIRTIO_RING=m`.
 */

#define pr_fmt(fmt) KBUILD_MODNAME "/virtio_net: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/if_arp.h>
#include <linux/scatterlist.h>
#include <linux/skbuff.h>
#include <linux/refcount.h>
#include <linux/slab.h>
#include <linux/delay.h>
#include <linux/mutex.h>
#include <net/xdp.h>

#include "../bourne.h"
#include "../kcompat.h"
#include "../btf.h"

#if IS_ENABLED(CONFIG_VIRTIO_NET)

#include <linux/virtio.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ring.h>
#include <linux/virtio_net.h>

#define BOURNE_VIRT_HDR_SIZE		64U
#define BOURNE_SENTINEL_REFS		0x40000000

#define BOURNE_VIRT_TYPE_MASK		3UL
#define BOURNE_VIRT_TYPE_SKB		0UL
#define BOURNE_VIRT_TYPE_SKB_ORPHAN	1UL
#define BOURNE_VIRT_TYPE_XDP		2UL

struct bourne_virtnet_sq {
	struct net_device	*dev;
	struct module		*drv_mod;
	struct virtio_device	*vdev;
	struct virtqueue	*vq;
	struct netdev_queue	*txq;
	struct sk_buff		*sentinel_skb;
	void			*sentinel_tok;
	void			*hdr_zero;
	dma_addr_t		hdr_zero_dma;
	u32			inflight;
	u8			hdr_len;
	bool			premapped;
	bool			indirect;
};

static DEFINE_MUTEX(virt_resolve_lock);
static bool virt_btf_ready;
static bool virt_sq_premapped;
static bool virt_has_xsk_pool;
static u32 sz_send_queue;
static u32 off_vi_vdev;
static u32 off_vi_dev;
static u32 off_vi_sq;
static u32 off_vi_curr_qp;
static u32 off_vi_hdr_len;
static u32 off_sq_vq;
static u32 off_sq_xsk_pool;

static typeof(virtqueue_add_outbuf) *fn_vq_add_outbuf;
static typeof(virtqueue_get_buf) *fn_vq_get_buf;
static typeof(virtqueue_kick_prepare) *fn_vq_kick_prepare;
static typeof(virtqueue_notify) *fn_vq_notify;
static typeof(virtqueue_dma_dev) *fn_vq_dma_dev;
static int (*fn_vq_add_outbuf_premapped)(struct virtqueue *vq,
					 struct scatterlist *sg,
					 unsigned int num, void *data,
					 gfp_t gfp);

static int bourne_virtnet_resolve_once(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	struct bourne_btf btf;
	int err;

	if (READ_ONCE(virt_btf_ready))
		return 0;

	mutex_lock(&virt_resolve_lock);
	if (virt_btf_ready) {
		mutex_unlock(&virt_resolve_lock);
		return 0;
	}

	fn_vq_add_outbuf = bourne_lookup_symbol("virtqueue_add_outbuf");
	fn_vq_get_buf = bourne_lookup_symbol("virtqueue_get_buf");
	fn_vq_kick_prepare = bourne_lookup_symbol("virtqueue_kick_prepare");
	fn_vq_notify = bourne_lookup_symbol("virtqueue_notify");
	fn_vq_dma_dev = bourne_lookup_symbol("virtqueue_dma_dev");
	if (!fn_vq_add_outbuf || !fn_vq_get_buf || !fn_vq_kick_prepare ||
	    !fn_vq_notify || !fn_vq_dma_dev) {
		mutex_unlock(&virt_resolve_lock);
		return -ENOENT;
	}

	err = bourne_btf_open("virtnet_info", &btf);
	if (err) {
		mutex_unlock(&virt_resolve_lock);
		return err;
	}

	if (BOURNE_BTF_SZ(&btf, "send_queue", &sz_send_queue) ||
	    BOURNE_BTF_OFF(&btf, "virtnet_info", "vdev", &off_vi_vdev) ||
	    BOURNE_BTF_OFF(&btf, "virtnet_info", "dev", &off_vi_dev) ||
	    BOURNE_BTF_OFF(&btf, "virtnet_info", "sq", &off_vi_sq) ||
	    BOURNE_BTF_OFF(&btf, "virtnet_info", "curr_queue_pairs",
			   &off_vi_curr_qp) ||
	    BOURNE_BTF_OFF(&btf, "virtnet_info", "hdr_len", &off_vi_hdr_len) ||
	    BOURNE_BTF_OFF(&btf, "send_queue", "vq", &off_sq_vq)) {
		bourne_btf_close(&btf);
		mutex_unlock(&virt_resolve_lock);
		return -EINVAL;
	}

	if (bourne_btf_offset(&btf, "send_queue", "xsk_pool",
			      &off_sq_xsk_pool) == 0) {
		virt_has_xsk_pool = true;
		fn_vq_add_outbuf_premapped =
			bourne_lookup_symbol("virtqueue_add_outbuf_premapped");
		virt_sq_premapped = (fn_vq_add_outbuf_premapped != NULL);
	}
	bourne_btf_close(&btf);
	smp_wmb();
	WRITE_ONCE(virt_btf_ready, true);
	mutex_unlock(&virt_resolve_lock);
	return 0;
#else
	return -EOPNOTSUPP;
#endif
}

static bool bourne_virtnet_match(struct net_device *dev)
{
	struct device *d;

	if (!dev || dev->type != ARPHRD_ETHER)
		return false;
	d = dev->dev.parent;
	return d && d->driver && strcmp(d->driver->name, "virtio_net") == 0;
}

static u16 bourne_virtnet_pool_size(struct net_device *dev)
{
	u8 *vi;

	if (bourne_virtnet_resolve_once() != 0)
		return 0;

	vi = netdev_priv(dev);
	if (*(struct net_device **)(vi + off_vi_dev) != dev)
		return 0;

	return *(u16 *)(vi + off_vi_curr_qp);
}

static dma_addr_t bourne_virt_map_hdr(struct virtqueue *vq, void *hdr, u8 len,
				      bool *err_out)
{
	struct device *dma_dev = fn_vq_dma_dev(vq);
	dma_addr_t addr;

	*err_out = false;
	if (!dma_dev)
		return virt_to_phys(hdr);

	addr = dma_map_single(dma_dev, hdr, len, DMA_TO_DEVICE);
	if (dma_mapping_error(dma_dev, addr))
		*err_out = true;
	return addr;
}

static void bourne_virt_unmap_hdr(struct virtqueue *vq, dma_addr_t addr, u8 len)
{
	struct device *dma_dev = fn_vq_dma_dev(vq);

	if (dma_dev && addr)
		dma_unmap_single(dma_dev, addr, len, DMA_TO_DEVICE);
}

static int bourne_virtnet_open(struct net_device *dev, u16 qid,
			       struct bourne_txq_config *cfg,
			       void **hw_priv_out)
{
	struct module *drv_mod = dev->dev.parent && dev->dev.parent->driver ?
				 dev->dev.parent->driver->owner : NULL;
	struct bourne_virtnet_sq *q;
	struct virtio_device *vdev;
	u8 *vi, *sq_arr, *sq;
	u16 curr_qp;
	u8 hdr_len;
	bool map_err;
	int err;

	if (drv_mod && !try_module_get(drv_mod))
		return -ENODEV;

	err = bourne_virtnet_resolve_once();
	if (err)
		goto err_put_mod;

	vi = netdev_priv(dev);
	if (*(struct net_device **)(vi + off_vi_dev) != dev) {
		err = -EINVAL;
		goto err_put_mod;
	}

	curr_qp = *(u16 *)(vi + off_vi_curr_qp);
	hdr_len = *(u8 *)(vi + off_vi_hdr_len);
	if (qid >= curr_qp) {
		err = -ENOSPC;
		goto err_put_mod;
	}
	if (hdr_len > BOURNE_VIRT_HDR_SIZE) {
		err = -EINVAL;
		goto err_put_mod;
	}

	vdev = *(struct virtio_device **)(vi + off_vi_vdev);
	sq_arr = *(u8 **)(vi + off_vi_sq);
	if (!vdev || !sq_arr) {
		err = -EINVAL;
		goto err_put_mod;
	}

	sq = sq_arr + (size_t)qid * sz_send_queue;

	if (virt_has_xsk_pool &&
	    READ_ONCE(*(void **)(sq + off_sq_xsk_pool)) != NULL) {
		err = -EBUSY;
		goto err_put_mod;
	}

	q = kzalloc(sizeof(*q), GFP_KERNEL);
	if (!q) {
		err = -ENOMEM;
		goto err_put_mod;
	}

	q->hdr_zero = kzalloc(BOURNE_VIRT_HDR_SIZE, GFP_KERNEL);
	q->sentinel_skb = alloc_skb(0, GFP_KERNEL);
	if (!q->hdr_zero || !q->sentinel_skb) {
		err = -ENOMEM;
		goto err_free;
	}
	refcount_set(&q->sentinel_skb->users, BOURNE_SENTINEL_REFS);

	q->dev = dev;
	q->drv_mod = drv_mod;
	q->vdev = vdev;
	q->vq = *(struct virtqueue **)(sq + off_sq_vq);
	q->txq = netdev_get_tx_queue(dev, qid);
	q->hdr_len = hdr_len;
	q->premapped = virt_sq_premapped;
	q->indirect = __virtio_test_bit(vdev, VIRTIO_RING_F_INDIRECT_DESC);
	q->sentinel_tok = q->premapped ?
		(void *)((unsigned long)q->sentinel_skb |
			 BOURNE_VIRT_TYPE_SKB_ORPHAN) :
		(void *)q->sentinel_skb;

	if (!q->vq) {
		err = -EINVAL;
		goto err_free;
	}

	if (q->premapped) {
		q->hdr_zero_dma = bourne_virt_map_hdr(q->vq, q->hdr_zero,
						      hdr_len, &map_err);
		if (map_err) {
			err = -ENOMEM;
			goto err_free;
		}
	}

	cfg->dma_dev = fn_vq_dma_dev(q->vq);
	cfg->pdev = NULL;
	cfg->dma_attrs = 0;
	cfg->tx_reserve = MAX_SKB_FRAGS + 8;
	cfg->need_pkt_va = false;
	cfg->shared_txq_lock = true;
	cfg->shared_txq_idx = qid;

	*hw_priv_out = q;
	pr_info("%s: sharing sq[%u] under __netif_tx_lock (mode=%s, 0 livepatch)\n",
		dev->name, qid, q->premapped ? "premapped" : "sg-page");
	return 0;

err_free:
	if (q->sentinel_skb) {
		refcount_set(&q->sentinel_skb->users, 1);
		kfree_skb(q->sentinel_skb);
	}
	kfree(q->hdr_zero);
	kfree(q);
err_put_mod:
	if (drv_mod)
		module_put(drv_mod);
	return err;
}

static u32 bourne_virtnet_reap(void *hw_priv)
{
	struct bourne_virtnet_sq *q = hw_priv;
	unsigned int len;
	u32 direct_done = 0, stock_done = 0, total_done;
	u32 skb_pkts = 0, skb_bytes = 0;
	int cur_refs;
	void *ptr;

	while ((ptr = fn_vq_get_buf(q->vq, &len)) != NULL) {
		unsigned long raw = (unsigned long)ptr;

		if (ptr == q->sentinel_tok) {
			direct_done++;
			continue;
		}

		if (q->premapped) {
			unsigned long tag = raw & BOURNE_VIRT_TYPE_MASK;
			void *unpacked = (void *)(raw & ~BOURNE_VIRT_TYPE_MASK);

			if (tag == BOURNE_VIRT_TYPE_SKB) {
				struct sk_buff *skb = unpacked;

				skb_pkts++;
				skb_bytes += skb->len;
				napi_consume_skb(skb, true);
			} else if (tag == BOURNE_VIRT_TYPE_SKB_ORPHAN) {
				napi_consume_skb((struct sk_buff *)unpacked,
						 true);
			} else if (tag == BOURNE_VIRT_TYPE_XDP) {
				xdp_return_frame((struct xdp_frame *)unpacked);
			}
		} else {
			if (raw & 1UL) {
				xdp_return_frame((struct xdp_frame *)(raw & ~1UL));
			} else {
				struct sk_buff *skb = ptr;

				skb_pkts++;
				skb_bytes += skb->len;
				napi_consume_skb(skb, true);
			}
		}
	}

	if (skb_pkts)
		netdev_tx_completed_queue(q->txq, skb_pkts, skb_bytes);

	cur_refs = refcount_read(&q->sentinel_skb->users);
	if (cur_refs < BOURNE_SENTINEL_REFS) {
		stock_done = (u32)(BOURNE_SENTINEL_REFS - cur_refs);
		refcount_add(stock_done, &q->sentinel_skb->users);
	}

	total_done = direct_done + stock_done;
	q->inflight = (q->inflight > total_done) ?
		      (q->inflight - total_done) : 0;

	if (q->vq->num_free >= MAX_SKB_FRAGS + 2 &&
	    netif_tx_queue_stopped(q->txq))
		netif_tx_wake_queue(q->txq);

	return total_done;
}

static void bourne_virtnet_close(struct net_device *dev, void *hw_priv)
{
	struct bourne_virtnet_sq *q = hw_priv;
	struct module *drv_mod;
	int retry;

	if (!q)
		return;

	drv_mod = q->drv_mod;
	for (retry = 0; retry < 100; retry++) {
		__netif_tx_lock_bh(q->txq);
		(void)bourne_virtnet_reap(q);
		__netif_tx_unlock_bh(q->txq);

		if (!q->inflight)
			break;
		if (retry == 0 && fn_vq_kick_prepare(q->vq))
			fn_vq_notify(q->vq);
		usleep_range(200, 500);
	}

	if (q->premapped)
		bourne_virt_unmap_hdr(q->vq, q->hdr_zero_dma, q->hdr_len);

	refcount_set(&q->sentinel_skb->users, 1);
	kfree_skb(q->sentinel_skb);
	kfree(q->hdr_zero);
	kfree(q);
	if (drv_mod)
		module_put(drv_mod);
}

static u32 bourne_virtnet_tx_room(void *hw_priv)
{
	struct bourne_virtnet_sq *q = hw_priv;

	return q->indirect ? q->vq->num_free : (q->vq->num_free >> 1);
}

static bool bourne_virtnet_has_inflight(void *hw_priv)
{
	struct bourne_virtnet_sq *q = hw_priv;

	return q->inflight > 0;
}

static u32 bourne_virtnet_xmit_batch(void *hw_priv,
				     const struct bourne_pkt *pkts, u32 count)
{
	struct bourne_virtnet_sq *q = hw_priv;
	struct scatterlist sg[2];
	u32 i;
	int err;

	for (i = 0; i < count; i++) {
		const struct bourne_pkt *pkt = &pkts[i];

		sg_init_table(sg, 2);
		if (q->premapped) {
			sg_dma_address(&sg[0]) = q->hdr_zero_dma;
			sg_dma_len(&sg[0]) = q->hdr_len;
			sg_dma_address(&sg[1]) = pkt->dma;
			sg_dma_len(&sg[1]) = pkt->len;
			err = fn_vq_add_outbuf_premapped(q->vq, sg, 2,
							 q->sentinel_tok,
							 GFP_ATOMIC);
		} else {
			sg_set_buf(&sg[0], q->hdr_zero, q->hdr_len);
			sg_set_page(&sg[1], pkt->page, pkt->len, pkt->page_off);
			err = fn_vq_add_outbuf(q->vq, sg, 2,
					       q->sentinel_tok,
					       GFP_ATOMIC);
		}

		if (unlikely(err))
			break;
		q->inflight++;
	}

	if (q->vq->num_free < MAX_SKB_FRAGS + 2)
		netif_tx_stop_queue(q->txq);

	if (likely(i > 0)) {
		if (fn_vq_kick_prepare(q->vq))
			fn_vq_notify(q->vq);
		txq_trans_cond_update(q->txq);
	}

	return i;
}

static const struct bourne_ops bourne_virtnet_ops = {
	.match		= bourne_virtnet_match,
	.pool_size	= bourne_virtnet_pool_size,
	.open		= bourne_virtnet_open,
	.close		= bourne_virtnet_close,
	.reap		= bourne_virtnet_reap,
	.tx_room	= bourne_virtnet_tx_room,
	.has_inflight	= bourne_virtnet_has_inflight,
	.xmit_batch	= bourne_virtnet_xmit_batch,
};

#else /* !IS_ENABLED(CONFIG_VIRTIO_NET) */

static bool bourne_virtnet_match_stub(struct net_device *dev)
{
	return false;
}

static u16 bourne_virtnet_pool_size_stub(struct net_device *dev)
{
	return 0;
}

static int bourne_virtnet_open_stub(struct net_device *dev, u16 qid,
				    struct bourne_txq_config *cfg,
				    void **hw_priv_out)
{
	return -EOPNOTSUPP;
}

static void bourne_virtnet_close_stub(struct net_device *dev, void *hw_priv) {}
static u32 bourne_virtnet_reap_stub(void *hw_priv) { return 0; }
static u32 bourne_virtnet_tx_room_stub(void *hw_priv) { return 0; }
static bool bourne_virtnet_has_inflight_stub(void *hw_priv) { return false; }
static u32 bourne_virtnet_xmit_stub(void *hw_priv,
				    const struct bourne_pkt *pkts,
				    u32 count) { return 0; }

static const struct bourne_ops bourne_virtnet_ops = {
	.match		= bourne_virtnet_match_stub,
	.pool_size	= bourne_virtnet_pool_size_stub,
	.open		= bourne_virtnet_open_stub,
	.close		= bourne_virtnet_close_stub,
	.reap		= bourne_virtnet_reap_stub,
	.tx_room	= bourne_virtnet_tx_room_stub,
	.has_inflight	= bourne_virtnet_has_inflight_stub,
	.xmit_batch	= bourne_virtnet_xmit_stub,
};

#endif /* IS_ENABLED(CONFIG_VIRTIO_NET) */

struct bourne_driver bourne_virtnet_drv = {
	.name	= "virtio_net",
	.owner	= THIS_MODULE,
	.ops	= &bourne_virtnet_ops,
};
