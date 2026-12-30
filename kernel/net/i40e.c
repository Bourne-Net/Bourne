// SPDX-License-Identifier: GPL-2.0
/*
 * bourne_i40e.c - Zero-livepatch Intel X710/XXV710/XL710 TX driver
 *
 * Implements `struct bourne_ops` by allocating free PF hardware TX queues
 * directly from `pf->qp_pile` (high-end downwards, keeping index `num_entries-1`
 * reserved for FDIR) — requiring ZERO `ethtool -L combined` reduction — and
 * programming their Fortville LAN HMC context (4096 descriptors + head
 * writeback) attached to Main VSI's TC0 `qs_handle` along with `QTX_CTL` /
 * `QTX_TAIL` registers directly. Falls back to spare Main VSI slots on old
 * kernels without BTF `i40e_pf.qp_pile`.
 *
 * Contains ZERO livepatches and coexists locklessly with stock `i40e`.
 */

#define pr_fmt(fmt) KBUILD_MODNAME "/i40e: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/pci.h>
#include <linux/if_arp.h>
#include <linux/delay.h>
#include <linux/io.h>
#include <linux/dma-mapping.h>

#include "../bourne.h"
#include "../kcompat.h"
#include "../btf.h"

#define BOURNE_I40E_RING_COUNT		4096U

#define BOURNE_I40E_GLGEN_STAT		0x0b612cUL
#define BOURNE_I40E_QTX_CTL(_q)		(0x104000UL + ((unsigned long)(_q) * 4UL))
#define BOURNE_I40E_QTX_TAIL(_q)	(0x108000UL + ((unsigned long)(_q) * 4UL))
#define BOURNE_I40E_QTX_CTL_PF_QUEUE	0x00000002U

#define BOURNE_I40E_TX_CMD_EOP		0x0001U
#define BOURNE_I40E_TX_CMD_RS		0x0002U
#define BOURNE_I40E_TX_CMD_ICRC		0x0004U

#define BOURNE_I40E_PILE_VALID_BIT	0x8000U
#define BOURNE_I40E_PILE_OWNER_TAG	(BOURNE_I40E_PILE_VALID_BIT | 0x7ffeU)

struct bourne_i40e_lump_tracking {
	u16 num_entries;
	u16 list[];
};

struct bourne_i40e_tx_desc {
	__le64 buffer_addr;
	__le64 cmd_type_offset_bsz;
};

/* Matches Fortville `struct i40e_hmc_obj_txq` in drivers/net/ethernet/intel/i40e */
struct bourne_i40e_hmc_txq {
	u16 head;
	u8  new_context;
	u64 base;
	u8  fc_ena;
	u8  timesync_ena;
	u8  fd_ena;
	u8  alt_vlan_ena;
	u16 thead_wb;
	u8  cpuid;
	u8  head_wb_ena;
	u16 qlen;
	u8  tphrdesc_ena;
	u8  tphrpacket_ena;
	u8  tphwdesc_ena;
	u64 head_wb_addr;
	u32 crc;
	u16 rdylist;
	u8  rdylist_act;
};

struct bourne_i40e_ring {
	struct pci_dev				*pdev;
	void					*vsi;
	void					*pf;
	struct bourne_i40e_lump_tracking	*pile;
	void __iomem				*hw_addr;
	void __iomem				*tail_reg;
	struct bourne_i40e_tx_desc		*desc;
	dma_addr_t				dma;
	size_t					dma_size;
	u16					count;
	u16					ntu;
	u16					ntc;
	u16					pf_q;
	u16					seid;
	bool					from_pile;
};

static bool i40e_syms_ready;
static bool has_pf_qp_pile;
static u32 off_vsi_netdev	= 0x000;
static u32 off_vsi_seid		= 0xd42;
static u32 off_vsi_base_queue	= 0xd48;
static u32 off_vsi_alloc_qp	= 0xd4a;
static u32 off_vsi_num_qp	= 0xd4e;
static u32 off_vsi_qs_handle	= 0xf64;
static u32 off_vsi_back		= 0xfa8;
static u32 off_pf_pdev		= 0x000;
static u32 off_pf_hw		= 0x128;
static u32 off_pf_qp_pile;
static u32 off_hw_addr		= 0x000;
static u32 off_hw_pf_id		= 0x25a;

static int (*fn_i40e_clear_lan_tx_queue_context)(void *hw, u16 pf_q);
static int (*fn_i40e_set_lan_tx_queue_context)(void *hw, u16 pf_q,
					       struct bourne_i40e_hmc_txq *s);
static int (*fn_i40e_control_wait_tx_q)(int seid, void *pf, int pf_q,
					bool is_xdp, bool enable);

static int bourne_i40e_resolve_once(void)
{
	if (READ_ONCE(i40e_syms_ready))
		return 0;

	fn_i40e_clear_lan_tx_queue_context =
		bourne_lookup_symbol("i40e_clear_lan_tx_queue_context");
	fn_i40e_set_lan_tx_queue_context =
		bourne_lookup_symbol("i40e_set_lan_tx_queue_context");
	fn_i40e_control_wait_tx_q =
		bourne_lookup_symbol("i40e_control_wait_tx_q");

	if (!fn_i40e_clear_lan_tx_queue_context ||
	    !fn_i40e_set_lan_tx_queue_context ||
	    !fn_i40e_control_wait_tx_q) {
		pr_err("failed to resolve i40e HMC / queue control helpers\n");
		return -ENOENT;
	}

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 11, 0)
	{
		struct bourne_btf btf;

		if (bourne_btf_open("i40e_vsi", &btf) == 0) {
			(void)bourne_btf_offset(&btf, "i40e_vsi", "netdev",
						&off_vsi_netdev);
			(void)bourne_btf_offset(&btf, "i40e_vsi", "seid",
						&off_vsi_seid);
			(void)bourne_btf_offset(&btf, "i40e_vsi", "base_queue",
						&off_vsi_base_queue);
			(void)bourne_btf_offset(&btf, "i40e_vsi",
						"alloc_queue_pairs",
						&off_vsi_alloc_qp);
			(void)bourne_btf_offset(&btf, "i40e_vsi",
						"num_queue_pairs",
						&off_vsi_num_qp);
			(void)bourne_btf_offset(&btf, "i40e_vsi",
						"info.qs_handle",
						&off_vsi_qs_handle);
			(void)bourne_btf_offset(&btf, "i40e_vsi", "back",
						&off_vsi_back);
			(void)bourne_btf_offset(&btf, "i40e_pf", "pdev",
						&off_pf_pdev);
			(void)bourne_btf_offset(&btf, "i40e_pf", "hw",
						&off_pf_hw);
			if (bourne_btf_offset(&btf, "i40e_pf", "qp_pile",
					      &off_pf_qp_pile) == 0)
				has_pf_qp_pile = true;
			(void)bourne_btf_offset(&btf, "i40e_hw", "hw_addr",
						&off_hw_addr);
			(void)bourne_btf_offset(&btf, "i40e_hw", "pf_id",
						&off_hw_pf_id);
			bourne_btf_close(&btf);
		}
	}
#endif

	WRITE_ONCE(i40e_syms_ready, true);
	return 0;
}

static bool bourne_i40e_match(struct net_device *dev)
{
	struct device *d;

	if (!dev || dev->type != ARPHRD_ETHER)
		return false;
	d = dev->dev.parent;
	return d && dev_is_pci(d) && d->driver &&
	       strcmp(d->driver->name, "i40e") == 0;
}

static u16 bourne_i40e_pool_size(struct net_device *dev)
{
	void *vsi, *pf;
	u16 alloc_qp, num_qp, target;

	if (bourne_i40e_resolve_once() != 0)
		return 0;

	vsi = *(void **)netdev_priv(dev);
	if (!vsi || *(struct net_device **)((u8 *)vsi + off_vsi_netdev) != dev)
		return 0;

	pf = *(void **)((u8 *)vsi + off_vsi_back);
	target = (u16)max_t(u32, 1U,
			    min_t(u32, READ_ONCE(dev->real_num_tx_queues),
				  U16_MAX));

	if (has_pf_qp_pile && pf) {
		struct bourne_i40e_lump_tracking *pile =
			*(struct bourne_i40e_lump_tracking **)(
				(u8 *)pf + off_pf_qp_pile);
		if (pile && pile->num_entries >= 2) {
			u16 free_cnt = 0;
			int idx;

			/* Keep index num_entries-1 untouched (reserved for FDIR) */
			for (idx = (int)pile->num_entries - 2; idx >= 0; idx--) {
				if (!(pile->list[idx] &
				      BOURNE_I40E_PILE_VALID_BIT))
					free_cnt++;
			}
			if (free_cnt)
				return min_t(u16, free_cnt, target);
		}
	}

	alloc_qp = *(u16 *)((u8 *)vsi + off_vsi_alloc_qp);
	num_qp = *(u16 *)((u8 *)vsi + off_vsi_num_qp);
	if (alloc_qp <= num_qp) {
		pr_err("%s: no free PF queue in qp_pile or Main VSI (num_qp=%u alloc_qp=%u)\n",
		       dev->name, num_qp, alloc_qp);
		return 0;
	}
	return min_t(u16, alloc_qp - num_qp, target);
}

static int bourne_i40e_open(struct net_device *dev, u16 qid,
			    struct bourne_txq_config *cfg, void **hw_priv_out)
{
	struct bourne_i40e_hmc_txq tx_ctx = {};
	struct bourne_i40e_lump_tracking *pile = NULL;
	struct bourne_i40e_ring *r;
	struct pci_dev *pdev;
	void *vsi, *pf, *hw;
	u16 alloc_qp, num_qp, base_q, qs_handle, pf_q = 0;
	bool from_pile = false;
	u8 pf_id;
	int err;

	err = bourne_i40e_resolve_once();
	if (err)
		return err;

	vsi = *(void **)netdev_priv(dev);
	if (!vsi || *(struct net_device **)((u8 *)vsi + off_vsi_netdev) != dev)
		return -EINVAL;

	pf = *(void **)((u8 *)vsi + off_vsi_back);
	if (!pf)
		return -EINVAL;
	pdev = *(struct pci_dev **)((u8 *)pf + off_pf_pdev);
	if (!pdev)
		return -EINVAL;

	/* Prefer allocating an unused PF queue from pf->qp_pile (no combined shrink) */
	if (has_pf_qp_pile) {
		pile = *(struct bourne_i40e_lump_tracking **)(
			(u8 *)pf + off_pf_qp_pile);
		if (pile && pile->num_entries >= 2) {
			int idx;

			for (idx = (int)pile->num_entries - 2; idx >= 0; idx--) {
				if (!(pile->list[idx] &
				      BOURNE_I40E_PILE_VALID_BIT)) {
					pile->list[idx] =
						BOURNE_I40E_PILE_OWNER_TAG;
					pf_q = (u16)idx;
					from_pile = true;
					break;
				}
			}
		}
	}

	if (!from_pile) {
		alloc_qp = *(u16 *)((u8 *)vsi + off_vsi_alloc_qp);
		num_qp = *(u16 *)((u8 *)vsi + off_vsi_num_qp);
		if (num_qp + qid >= alloc_qp) {
			pr_err("%s: no spare PF queue (num_qp=%u alloc_qp=%u)\n",
			       dev->name, num_qp, alloc_qp);
			return -ENOSPC;
		}
		base_q = *(u16 *)((u8 *)vsi + off_vsi_base_queue);
		pf_q = base_q + (alloc_qp - 1 - qid);
	}

	hw = (u8 *)pf + off_pf_hw;

	r = kzalloc(sizeof(*r), GFP_KERNEL);
	if (!r) {
		err = -ENOMEM;
		goto err_release_pile;
	}

	r->pdev = pdev;
	r->vsi = vsi;
	r->pf = pf;
	r->pile = pile;
	r->from_pile = from_pile;
	r->hw_addr = *(void __iomem **)((u8 *)hw + off_hw_addr);
	r->count = BOURNE_I40E_RING_COUNT;
	r->pf_q = pf_q;
	r->seid = *(u16 *)((u8 *)vsi + off_vsi_seid);
	r->dma_size = ALIGN((r->count + 2) * sizeof(*r->desc), 4096);

	if (!r->hw_addr) {
		err = -EINVAL;
		goto err_free;
	}

	r->desc = dma_alloc_coherent(&pdev->dev, r->dma_size, &r->dma,
				     GFP_KERNEL);
	if (!r->desc) {
		err = -ENOMEM;
		goto err_free;
	}

	err = fn_i40e_control_wait_tx_q(r->seid, pf, r->pf_q, false, false);
	if (err)
		goto err_dma;

	err = fn_i40e_clear_lan_tx_queue_context(hw, r->pf_q);
	if (err)
		goto err_dma;

	qs_handle = le16_to_cpu(*(__le16 *)((u8 *)vsi + off_vsi_qs_handle));
	tx_ctx.new_context = 1;
	tx_ctx.base = r->dma >> 7;
	tx_ctx.qlen = r->count;
	tx_ctx.head_wb_ena = 1;
	tx_ctx.head_wb_addr = r->dma + r->count * sizeof(*r->desc);
	tx_ctx.rdylist = qs_handle;
	tx_ctx.rdylist_act = 0;

	err = fn_i40e_set_lan_tx_queue_context(hw, r->pf_q, &tx_ctx);
	if (err)
		goto err_dma;

	pf_id = *(u8 *)((u8 *)hw + off_hw_pf_id);
	writel(BOURNE_I40E_QTX_CTL_PF_QUEUE | (((u32)pf_id << 2) & 0x3cU),
	       r->hw_addr + BOURNE_I40E_QTX_CTL(r->pf_q));
	(void)readl(r->hw_addr + BOURNE_I40E_GLGEN_STAT);

	r->tail_reg = r->hw_addr + BOURNE_I40E_QTX_TAIL(r->pf_q);
	writel(0, r->tail_reg);

	err = fn_i40e_control_wait_tx_q(r->seid, pf, r->pf_q, false, true);
	if (err)
		goto err_dma;

	cfg->dma_dev = &pdev->dev;
	cfg->pdev = pdev;
	cfg->dma_attrs = DMA_ATTR_WEAK_ORDERING | DMA_ATTR_SKIP_CPU_SYNC;
	cfg->tx_reserve = 0;
	cfg->need_pkt_va = false;
	cfg->shared_txq_lock = false;

	*hw_priv_out = r;
	pr_info("%s: opened standalone PF TX queue %u via %s (depth=%u, 0 livepatch)\n",
		dev->name, r->pf_q, from_pile ? "pf->qp_pile" : "vsi-spare",
		r->count);
	return 0;

err_dma:
	dma_free_coherent(&pdev->dev, r->dma_size, r->desc, r->dma);
err_free:
	kfree(r);
err_release_pile:
	if (from_pile && pile &&
	    pile->list[pf_q] == BOURNE_I40E_PILE_OWNER_TAG)
		pile->list[pf_q] = 0;
	return err;
}

static void bourne_i40e_close(struct net_device *dev, void *hw_priv)
{
	struct bourne_i40e_ring *r = hw_priv;
	int wait;

	if (!r)
		return;

	for (wait = 0; wait < 200; wait++) {
		u32 head = le32_to_cpu(*(volatile __le32 *)&r->desc[r->count]);

		if ((u16)head == r->ntu)
			break;
		usleep_range(100, 200);
	}

	(void)fn_i40e_control_wait_tx_q(r->seid, r->pf, r->pf_q, false, false);
	if (r->from_pile && r->pile &&
	    r->pile->list[r->pf_q] == BOURNE_I40E_PILE_OWNER_TAG)
		r->pile->list[r->pf_q] = 0;
	dma_free_coherent(&r->pdev->dev, r->dma_size, r->desc, r->dma);
	kfree(r);
}

static u32 bourne_i40e_tx_room(void *hw_priv)
{
	struct bourne_i40e_ring *r = hw_priv;
	u16 ntc = r->ntc, ntu = r->ntu, count = r->count;

	return ((ntc > ntu) ? 0 : count) + ntc - ntu - 1;
}

static bool bourne_i40e_has_inflight(void *hw_priv)
{
	struct bourne_i40e_ring *r = hw_priv;

	return READ_ONCE(r->ntu) != READ_ONCE(r->ntc);
}

static u32 bourne_i40e_reap(void *hw_priv)
{
	struct bourne_i40e_ring *r = hw_priv;
	u16 count = r->count, ntc = r->ntc;
	u32 head = le32_to_cpu(*(volatile __le32 *)&r->desc[count]);
	u32 completed;

	if (head < ntc)
		head += count;
	completed = head - ntc;

	if (completed) {
		dma_rmb();
		ntc += completed;
		if (ntc >= count)
			ntc -= count;
		WRITE_ONCE(r->ntc, ntc);
	}
	return completed;
}

static u32 bourne_i40e_xmit_batch(void *hw_priv, const struct bourne_pkt *pkts,
				  u32 count)
{
	struct bourne_i40e_ring *r = hw_priv;
	u16 ntu = r->ntu, ring_cnt = r->count;
	u32 i;

	for (i = 0; i < count; i++) {
		const struct bourne_pkt *pkt = &pkts[i];
		u32 cmd = BOURNE_I40E_TX_CMD_EOP | BOURNE_I40E_TX_CMD_RS |
			  BOURNE_I40E_TX_CMD_ICRC;

		r->desc[ntu].buffer_addr = cpu_to_le64(pkt->dma);
		r->desc[ntu].cmd_type_offset_bsz = cpu_to_le64(
			((u64)cmd << 4) | ((u64)pkt->len << 34));

		if (unlikely(++ntu == ring_cnt))
			ntu = 0;
	}

	if (likely(count)) {
		WRITE_ONCE(r->ntu, ntu);
		wmb();
		writel(ntu, r->tail_reg);
	}
	return count;
}

static const struct bourne_ops bourne_i40e_ops = {
	.match		= bourne_i40e_match,
	.pool_size	= bourne_i40e_pool_size,
	.open		= bourne_i40e_open,
	.close		= bourne_i40e_close,
	.reap		= bourne_i40e_reap,
	.tx_room	= bourne_i40e_tx_room,
	.has_inflight	= bourne_i40e_has_inflight,
	.xmit_batch	= bourne_i40e_xmit_batch,
};

struct bourne_driver bourne_i40e_drv = {
	.name	= "i40e",
	.owner	= THIS_MODULE,
	.ops	= &bourne_i40e_ops,
};
