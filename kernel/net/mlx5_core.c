// SPDX-License-Identifier: GPL-2.0
/*
 * net/mlx5_core.c - Zero-livepatch Mellanox/NVIDIA ConnectX backend (`bourne.ko`)
 *
 * Implements `struct bourne_ops` on top of `mlx5_core`'s exported hardware
 * primitives. Resolves `mlx5_core` control-plane symbols lazily at `open()`
 * time so `bourne.ko` has ZERO hard module dependency on `mlx5_core.ko` and
 * loads cleanly on non-Mellanox hosts as well.
 */

#define pr_fmt(fmt) KBUILD_MODNAME "/mlx5_core: " fmt

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/pci.h>
#include <linux/if_arp.h>
#include <linux/cache.h>
#include <linux/mutex.h>

#include "../bourne.h"
#include "../kcompat.h"

#if IS_ENABLED(CONFIG_MLX5_CORE)

#include <linux/mlx5/driver.h>
#include <linux/mlx5/mlx5_ifc.h>
#include <linux/mlx5/cq.h>
#include <linux/mlx5/qp.h>
#include <linux/mlx5/doorbell.h>
#include <linux/mlx5/transobj.h>
#include <linux/mlx5/vport.h>

#define BOURNE_MLX5_LOG_SQ_SZ		12	/* 4096 WQEBBs */
#define BOURNE_MLX5_LOG_CQ_SZ		12	/* 4096 CQEs */
#define BOURNE_MLX5_CQ_BUDGET		256U
#define BOURNE_MLX5_L2_INLINE_LEN	18U

struct bourne_mlx5_wqe64 {
	struct mlx5_wqe_ctrl_seg	ctrl;
	struct mlx5_wqe_eth_seg		eth;
	u8				pad[32];
};

struct bourne_mlx5_syms {
	typeof(mlx5_core_alloc_pd)                 *alloc_pd;
	typeof(mlx5_core_dealloc_pd)               *dealloc_pd;
	typeof(mlx5_core_alloc_transport_domain)   *alloc_td;
	typeof(mlx5_core_dealloc_transport_domain) *dealloc_td;
	typeof(mlx5_core_create_mkey)              *create_mkey;
	typeof(mlx5_core_destroy_mkey)             *destroy_mkey;
	typeof(mlx5_core_create_tis)               *create_tis;
	typeof(mlx5_core_destroy_tis)              *destroy_tis;
	typeof(mlx5_get_uars_page)                 *get_uars_page;
	typeof(mlx5_put_uars_page)                 *put_uars_page;
	typeof(mlx5_comp_eqn_get)                  *comp_eqn_get;
	typeof(mlx5_db_alloc_node)                 *db_alloc_node;
	typeof(mlx5_db_free)                       *db_free;
	typeof(mlx5_frag_buf_alloc_node)           *frag_buf_alloc_node;
	typeof(mlx5_frag_buf_free)                 *frag_buf_free;
	typeof(mlx5_fill_page_frag_array)          *fill_page_frag_array;
	typeof(mlx5_core_create_cq)                *create_cq;
	typeof(mlx5_core_destroy_cq)               *destroy_cq;
	typeof(mlx5_cmd_exec)                      *cmd_exec;
	typeof(mlx5_core_modify_sq)                *modify_sq;
	typeof(mlx5_query_nic_vport_min_inline)    *query_nic_vport_min_inline;
};

static DEFINE_MUTEX(mlx5_sym_lock);
static bool mlx5_sym_ready;
static struct bourne_mlx5_syms msyms;

#define BOURNE_MLX5_RESOLVE(field, sym) do {				\
	msyms.field = bourne_lookup_symbol(#sym);			\
	if (!msyms.field) {						\
		pr_err("failed to resolve symbol '%s'\n", #sym);	\
		mutex_unlock(&mlx5_sym_lock);				\
		return -ENOENT;						\
	}								\
} while (0)

static int bourne_mlx5_resolve_syms(void)
{
	if (READ_ONCE(mlx5_sym_ready))
		return 0;

	mutex_lock(&mlx5_sym_lock);
	if (mlx5_sym_ready) {
		mutex_unlock(&mlx5_sym_lock);
		return 0;
	}

	BOURNE_MLX5_RESOLVE(alloc_pd, mlx5_core_alloc_pd);
	BOURNE_MLX5_RESOLVE(dealloc_pd, mlx5_core_dealloc_pd);
	BOURNE_MLX5_RESOLVE(alloc_td, mlx5_core_alloc_transport_domain);
	BOURNE_MLX5_RESOLVE(dealloc_td, mlx5_core_dealloc_transport_domain);
	BOURNE_MLX5_RESOLVE(create_mkey, mlx5_core_create_mkey);
	BOURNE_MLX5_RESOLVE(destroy_mkey, mlx5_core_destroy_mkey);
	BOURNE_MLX5_RESOLVE(create_tis, mlx5_core_create_tis);
	BOURNE_MLX5_RESOLVE(destroy_tis, mlx5_core_destroy_tis);
	BOURNE_MLX5_RESOLVE(get_uars_page, mlx5_get_uars_page);
	BOURNE_MLX5_RESOLVE(put_uars_page, mlx5_put_uars_page);
	BOURNE_MLX5_RESOLVE(comp_eqn_get, mlx5_comp_eqn_get);
	BOURNE_MLX5_RESOLVE(db_alloc_node, mlx5_db_alloc_node);
	BOURNE_MLX5_RESOLVE(db_free, mlx5_db_free);
	BOURNE_MLX5_RESOLVE(frag_buf_alloc_node, mlx5_frag_buf_alloc_node);
	BOURNE_MLX5_RESOLVE(frag_buf_free, mlx5_frag_buf_free);
	BOURNE_MLX5_RESOLVE(fill_page_frag_array, mlx5_fill_page_frag_array);
	BOURNE_MLX5_RESOLVE(create_cq, mlx5_core_create_cq);
	BOURNE_MLX5_RESOLVE(destroy_cq, mlx5_core_destroy_cq);
	BOURNE_MLX5_RESOLVE(cmd_exec, mlx5_cmd_exec);
	BOURNE_MLX5_RESOLVE(modify_sq, mlx5_core_modify_sq);
	BOURNE_MLX5_RESOLVE(query_nic_vport_min_inline,
			    mlx5_query_nic_vport_min_inline);

	smp_wmb();
	WRITE_ONCE(mlx5_sym_ready, true);
	mutex_unlock(&mlx5_sym_lock);
	return 0;
}

struct bourne_mlx5_sq {
	struct mlx5_core_dev		*mdev;
	struct module			*mdev_mod;
	struct mlx5_uars_page		*uar;
	void __iomem			*uar_bf;

	u32				pdn;
	u32				tdn;
	u32				mkey;
	__be32				mkey_be;
	u32				tisn;
	u32				sqn;

	struct mlx5_db			cq_db;
	struct mlx5_frag_buf		cq_buf;
	struct mlx5_frag_buf_ctrl	cq_fbc;
	struct mlx5_core_cq		mcq;
	u32				cq_cc;
	u8				cqe_off;

	struct mlx5_db			sq_db;
	struct mlx5_frag_buf		sq_buf;
	struct mlx5_frag_buf_ctrl	sq_fbc;
	u16				sq_pc;
	u16				sq_cc;
	u16				sq_mask;
	u8				min_inline;
};

static struct mlx5_core_dev *bourne_netdev_to_mdev(struct net_device *dev,
						   struct module **mod_out)
{
	struct device *d;
	struct pci_dev *pdev;
	struct mlx5_core_dev *mdev;

	if (!dev || dev->type != ARPHRD_ETHER)
		return NULL;

	for (d = dev->dev.parent; d && !dev_is_pci(d); d = d->parent)
		;
	if (!d || !d->driver || strcmp(d->driver->name, "mlx5_core") != 0)
		return NULL;

	pdev = to_pci_dev(d);
	mdev = pci_get_drvdata(pdev);
	if (!mdev || mdev->pdev != pdev)
		return NULL;

	if (mod_out)
		*mod_out = d->driver->owner;
	return mdev;
}

static bool bourne_mlx5_match(struct net_device *dev)
{
	return bourne_netdev_to_mdev(dev, NULL) != NULL;
}

static u16 bourne_mlx5_pool_size(struct net_device *dev)
{
	u32 q = READ_ONCE(dev->real_num_tx_queues);

	return (u16)max_t(u32, 1U, min_t(u32, q, U16_MAX));
}

static void bourne_mlx5_cq_comp(struct mlx5_core_cq *mcq, struct mlx5_eqe *eqe)
{
	/* CQ is never armed; completions are polled via core TX NAPI hrtimer */
}

static void bourne_mlx5_cq_event(struct mlx5_core_cq *mcq,
				 enum mlx5_event type)
{
	pr_warn("CQ 0x%x event %d\n", mcq->cqn, type);
}

static int bourne_mlx5_create_pa_mkey(struct mlx5_core_dev *mdev, u32 pdn,
				      u32 *out_mkey)
{
	int inlen = MLX5_ST_SZ_BYTES(create_mkey_in);
	u32 *in;
	void *mkc;
	int err;

	in = kvzalloc(inlen, GFP_KERNEL);
	if (!in)
		return -ENOMEM;

	mkc = MLX5_ADDR_OF(create_mkey_in, in, memory_key_mkey_entry);
	MLX5_SET(mkc, mkc, access_mode_1_0, MLX5_MKC_ACCESS_MODE_PA);
	MLX5_SET(mkc, mkc, lw, 1);
	MLX5_SET(mkc, mkc, lr, 1);
	MLX5_SET(mkc, mkc, pd, pdn);
	MLX5_SET(mkc, mkc, length64, 1);
	MLX5_SET(mkc, mkc, qpn, 0xffffff);

	err = msyms.create_mkey(mdev, out_mkey, in, inlen);
	kvfree(in);
	return err;
}

static int bourne_mlx5_create_tis(struct mlx5_core_dev *mdev, u32 tdn,
				  u32 *out_tisn)
{
	u32 in[MLX5_ST_SZ_DW(create_tis_in)] = {};
	void *tisc = MLX5_ADDR_OF(create_tis_in, in, ctx);

	MLX5_SET(tisc, tisc, transport_domain, tdn);
	return msyms.create_tis(mdev, in, out_tisn);
}

static int bourne_mlx5_open_cq(struct bourne_mlx5_sq *q, u16 qid)
{
	struct mlx5_core_dev *mdev = q->mdev;
	int node = dev_to_node(&mdev->pdev->dev);
	u8 log_stride = (cache_line_size() == 128) ? 7 : 6;
	u32 cq_entries = 1U << BOURNE_MLX5_LOG_CQ_SZ;
	u32 out[MLX5_ST_SZ_DW(create_cq_out)] = {};
	int eqn = 0, inlen, err;
	u32 *in, i;
	void *cqc;

	if (msyms.comp_eqn_get(mdev, qid, &eqn)) {
		err = msyms.comp_eqn_get(mdev, 0, &eqn);
		if (err)
			return err;
	}

	err = msyms.db_alloc_node(mdev, &q->cq_db, node);
	if (err)
		return err;
	*q->cq_db.db = 0;
	q->cq_db.db[1] = 0;

	err = msyms.frag_buf_alloc_node(mdev, cq_entries << log_stride,
					&q->cq_buf, node);
	if (err)
		goto err_db;

	mlx5_init_fbc(q->cq_buf.frags, log_stride, BOURNE_MLX5_LOG_CQ_SZ,
		      &q->cq_fbc);
	q->cq_fbc.log_frag_strides = q->cq_buf.page_shift - log_stride;
	q->cq_fbc.frag_sz_m1 = (1U << q->cq_fbc.log_frag_strides) - 1;
	q->cqe_off = (log_stride == 7) ? 64 : 0;

	for (i = 0; i < cq_entries; i++) {
		struct mlx5_cqe64 *cqe =
			(void *)((u8 *)mlx5_frag_buf_get_wqe(&q->cq_fbc, i) +
				 q->cqe_off);
		cqe->op_own = (MLX5_CQE_INVALID << 4) | MLX5_CQE_OWNER_MASK;
	}

	inlen = MLX5_ST_SZ_BYTES(create_cq_in) +
		sizeof(__be64) * q->cq_buf.npages;
	in = kvzalloc(inlen, GFP_KERNEL);
	if (!in) {
		err = -ENOMEM;
		goto err_buf;
	}

	cqc = MLX5_ADDR_OF(create_cq_in, in, cq_context);
	MLX5_SET(cqc, cqc, cqe_sz, (log_stride == 7) ? 1 : 0);
	MLX5_SET(cqc, cqc, log_cq_size, BOURNE_MLX5_LOG_CQ_SZ);
	MLX5_SET(cqc, cqc, c_eqn_or_apu_element, eqn);
	MLX5_SET(cqc, cqc, uar_page, q->uar->index);
	MLX5_SET(cqc, cqc, log_page_size,
		 q->cq_buf.page_shift - MLX5_ADAPTER_PAGE_SHIFT);
	MLX5_SET64(cqc, cqc, dbr_addr, q->cq_db.dma);
	msyms.fill_page_frag_array(&q->cq_buf,
				   (__be64 *)MLX5_ADDR_OF(create_cq_in, in, pas));

	q->mcq.cqe_sz = 64;
	q->mcq.set_ci_db = q->cq_db.db;
	q->mcq.arm_db = q->cq_db.db + 1;
#if LINUX_VERSION_CODE < KERNEL_VERSION(6, 13, 0)
	q->mcq.uar = q->uar;
#endif
	q->mcq.comp = bourne_mlx5_cq_comp;
	q->mcq.event = bourne_mlx5_cq_event;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 15, 0)
	err = msyms.create_cq(mdev, &q->mcq, in, inlen, out, sizeof(out));
#else
	(void)out;
	err = msyms.create_cq(mdev, &q->mcq, in, inlen);
#endif
	kvfree(in);
	if (err)
		goto err_buf;

	return 0;

err_buf:
	msyms.frag_buf_free(mdev, &q->cq_buf);
err_db:
	msyms.db_free(mdev, &q->cq_db);
	return err;
}

static void bourne_mlx5_close_cq(struct bourne_mlx5_sq *q)
{
	msyms.destroy_cq(q->mdev, &q->mcq);
	msyms.frag_buf_free(q->mdev, &q->cq_buf);
	msyms.db_free(q->mdev, &q->cq_db);
}

static void bourne_mlx5_destroy_sq_cmd(struct mlx5_core_dev *mdev, u32 sqn)
{
	u32 in[MLX5_ST_SZ_DW(destroy_sq_in)] = {};
	u32 out[MLX5_ST_SZ_DW(destroy_sq_out)] = {};

	MLX5_SET(destroy_sq_in, in, opcode, MLX5_CMD_OP_DESTROY_SQ);
	MLX5_SET(destroy_sq_in, in, sqn, sqn);
	(void)msyms.cmd_exec(mdev, in, sizeof(in), out, sizeof(out));
}

static int bourne_mlx5_create_sq_hw(struct bourne_mlx5_sq *q, u8 min_inline)
{
	struct mlx5_core_dev *mdev = q->mdev;
	u32 out[MLX5_ST_SZ_DW(create_sq_out)] = {};
	u32 mod_in[MLX5_ST_SZ_DW(modify_sq_in)] = {};
	int inlen = MLX5_ST_SZ_BYTES(create_sq_in) +
		    sizeof(__be64) * q->sq_buf.npages;
	u32 *in;
	void *sqc, *wq, *mod_sqc;
	int err;

	in = kvzalloc(inlen, GFP_KERNEL);
	if (!in)
		return -ENOMEM;

	MLX5_SET(create_sq_in, in, opcode, MLX5_CMD_OP_CREATE_SQ);
	sqc = MLX5_ADDR_OF(create_sq_in, in, ctx);
	MLX5_SET(sqc, sqc, flush_in_error_en, 1);
	MLX5_SET(sqc, sqc, min_wqe_inline_mode, min_inline);
	MLX5_SET(sqc, sqc, state, MLX5_SQC_STATE_RST);
	MLX5_SET(sqc, sqc, tis_lst_sz, 1);
	MLX5_SET(sqc, sqc, cqn, q->mcq.cqn);
	MLX5_SET(sqc, sqc, tis_num_0, q->tisn);

	wq = MLX5_ADDR_OF(sqc, sqc, wq);
	MLX5_SET(wq, wq, wq_type, MLX5_WQ_TYPE_CYCLIC);
	MLX5_SET(wq, wq, uar_page, q->uar->index);
	MLX5_SET(wq, wq, pd, q->pdn);
	MLX5_SET64(wq, wq, dbr_addr, q->sq_db.dma);
	MLX5_SET(wq, wq, log_wq_stride, 6);
	MLX5_SET(wq, wq, log_wq_sz, BOURNE_MLX5_LOG_SQ_SZ);
	MLX5_SET(wq, wq, log_wq_pg_sz,
		 q->sq_buf.page_shift - MLX5_ADAPTER_PAGE_SHIFT);
	msyms.fill_page_frag_array(&q->sq_buf,
				   (__be64 *)MLX5_ADDR_OF(wq, wq, pas));

	err = msyms.cmd_exec(mdev, in, inlen, out, sizeof(out));
	kvfree(in);
	if (err)
		return err;

	q->sqn = MLX5_GET(create_sq_out, out, sqn);

	MLX5_SET(modify_sq_in, mod_in, sq_state, MLX5_SQC_STATE_RST);
	mod_sqc = MLX5_ADDR_OF(modify_sq_in, mod_in, ctx);
	MLX5_SET(sqc, mod_sqc, state, MLX5_SQC_STATE_RDY);
	err = msyms.modify_sq(mdev, q->sqn, mod_in);
	if (err) {
		bourne_mlx5_destroy_sq_cmd(mdev, q->sqn);
		q->sqn = 0;
		return err;
	}

	q->min_inline = min_inline;
	return 0;
}

static int bourne_mlx5_open_sq(struct bourne_mlx5_sq *q)
{
	struct mlx5_core_dev *mdev = q->mdev;
	int node = dev_to_node(&mdev->pdev->dev);
	u32 sq_entries = 1U << BOURNE_MLX5_LOG_SQ_SZ;
	u8 wqe_inl_cap = MLX5_CAP_ETH(mdev, wqe_inline_mode);
	u8 min_inl = MLX5_INLINE_MODE_L2;
	int err;

	if (wqe_inl_cap == MLX5_CAP_INLINE_MODE_NOT_REQUIRED) {
		min_inl = MLX5_INLINE_MODE_NONE;
	} else if (wqe_inl_cap == MLX5_CAP_INLINE_MODE_VPORT_CONTEXT) {
		u8 vport_inl = MLX5_INLINE_MODE_L2;

		if (msyms.query_nic_vport_min_inline(mdev, 0, &vport_inl) == 0 &&
		    vport_inl <= MLX5_INLINE_MODE_L2)
			min_inl = vport_inl;
	}

	err = msyms.db_alloc_node(mdev, &q->sq_db, node);
	if (err)
		return err;
	*q->sq_db.db = 0;

	err = msyms.frag_buf_alloc_node(mdev, sq_entries << 6, &q->sq_buf, node);
	if (err)
		goto err_db;

	mlx5_init_fbc(q->sq_buf.frags, 6, BOURNE_MLX5_LOG_SQ_SZ, &q->sq_fbc);
	q->sq_fbc.log_frag_strides = q->sq_buf.page_shift - 6;
	q->sq_fbc.frag_sz_m1 = (1U << q->sq_fbc.log_frag_strides) - 1;
	q->sq_mask = (u16)q->sq_fbc.sz_m1;

	err = bourne_mlx5_create_sq_hw(q, min_inl);
	if (err && min_inl != MLX5_INLINE_MODE_L2)
		err = bourne_mlx5_create_sq_hw(q, MLX5_INLINE_MODE_L2);
	if (err)
		goto err_buf;

	return 0;

err_buf:
	msyms.frag_buf_free(mdev, &q->sq_buf);
err_db:
	msyms.db_free(mdev, &q->sq_db);
	return err;
}

static void bourne_mlx5_close_sq(struct bourne_mlx5_sq *q)
{
	bourne_mlx5_destroy_sq_cmd(q->mdev, q->sqn);
	msyms.frag_buf_free(q->mdev, &q->sq_buf);
	msyms.db_free(q->mdev, &q->sq_db);
}

static int bourne_mlx5_open(struct net_device *dev, u16 qid,
			    struct bourne_txq_config *cfg, void **hw_priv_out)
{
	struct module *mdev_mod = NULL;
	struct mlx5_core_dev *mdev = bourne_netdev_to_mdev(dev, &mdev_mod);
	struct bourne_mlx5_sq *q;
	int err;

	BUILD_BUG_ON(sizeof(struct bourne_mlx5_wqe64) != 64);

	if (!mdev)
		return -ENODEV;

	if (mdev_mod && !try_module_get(mdev_mod))
		return -ENODEV;

	err = bourne_mlx5_resolve_syms();
	if (err)
		goto err_put_mod;

	q = kzalloc(sizeof(*q), GFP_KERNEL);
	if (!q) {
		err = -ENOMEM;
		goto err_put_mod;
	}

	q->mdev = mdev;
	q->mdev_mod = mdev_mod;

	q->uar = msyms.get_uars_page(mdev);
	if (IS_ERR(q->uar)) {
		err = PTR_ERR(q->uar);
		goto err_free;
	}
	q->uar_bf = q->uar->map + MLX5_BF_OFFSET;

	err = msyms.alloc_pd(mdev, &q->pdn);
	if (err)
		goto err_uar;

	err = msyms.alloc_td(mdev, &q->tdn);
	if (err)
		goto err_pd;

	err = bourne_mlx5_create_pa_mkey(mdev, q->pdn, &q->mkey);
	if (err)
		goto err_td;
	q->mkey_be = cpu_to_be32(q->mkey);

	err = bourne_mlx5_create_tis(mdev, q->tdn, &q->tisn);
	if (err)
		goto err_mkey;

	err = bourne_mlx5_open_cq(q, qid);
	if (err)
		goto err_tis;

	err = bourne_mlx5_open_sq(q);
	if (err)
		goto err_cq;

	cfg->dma_dev = &mdev->pdev->dev;
	cfg->pdev = mdev->pdev;
	cfg->dma_attrs = DMA_ATTR_SKIP_CPU_SYNC;
	cfg->tx_reserve = 0;
	cfg->min_pkt_len = (q->min_inline == MLX5_INLINE_MODE_NONE) ?
			   ETH_HLEN : BOURNE_MLX5_L2_INLINE_LEN;
	cfg->need_pkt_va = (q->min_inline != MLX5_INLINE_MODE_NONE);
	cfg->shared_txq_lock = false;

	*hw_priv_out = q;
	pr_info("%s: opened standalone HW SQ=0x%x CQ=0x%x TIS=0x%x (inline=%s, 0 livepatch)\n",
		dev->name, q->sqn, q->mcq.cqn, q->tisn,
		q->min_inline == MLX5_INLINE_MODE_NONE ? "none" : "l2");
	return 0;

err_cq:
	bourne_mlx5_close_cq(q);
err_tis:
	msyms.destroy_tis(mdev, q->tisn);
err_mkey:
	msyms.destroy_mkey(mdev, q->mkey);
err_td:
	msyms.dealloc_td(mdev, q->tdn);
err_pd:
	msyms.dealloc_pd(mdev, q->pdn);
err_uar:
	msyms.put_uars_page(mdev, q->uar);
err_free:
	kfree(q);
err_put_mod:
	if (mdev_mod)
		module_put(mdev_mod);
	return err;
}

static void bourne_mlx5_close(struct net_device *dev, void *hw_priv)
{
	struct bourne_mlx5_sq *q = hw_priv;
	struct mlx5_core_dev *mdev;
	struct module *mdev_mod;

	if (!q)
		return;

	mdev = q->mdev;
	mdev_mod = q->mdev_mod;
	bourne_mlx5_close_sq(q);
	bourne_mlx5_close_cq(q);
	msyms.destroy_tis(mdev, q->tisn);
	msyms.destroy_mkey(mdev, q->mkey);
	msyms.dealloc_td(mdev, q->tdn);
	msyms.dealloc_pd(mdev, q->pdn);
	msyms.put_uars_page(mdev, q->uar);
	kfree(q);
	if (mdev_mod)
		module_put(mdev_mod);
}

static u32 bourne_mlx5_tx_room(void *hw_priv)
{
	struct bourne_mlx5_sq *q = hw_priv;
	u32 sq_sz = (u32)q->sq_mask + 1;
	u32 used = (u16)(READ_ONCE(q->sq_pc) - READ_ONCE(q->sq_cc));

	return (used + 2 < sq_sz) ? (sq_sz - used - 1) : 0;
}

static bool bourne_mlx5_has_inflight(void *hw_priv)
{
	struct bourne_mlx5_sq *q = hw_priv;

	return READ_ONCE(q->sq_pc) != READ_ONCE(q->sq_cc);
}

static u32 bourne_mlx5_reap(void *hw_priv)
{
	struct bourne_mlx5_sq *q = hw_priv;
	u32 cq_cc = q->cq_cc, cqes = 0, completed = 0;
	u16 sq_cc = q->sq_cc, sq_pc = q->sq_pc;

	do {
		u32 ci = cq_cc & q->cq_fbc.sz_m1;
		struct mlx5_cqe64 *cqe =
			(void *)((u8 *)mlx5_frag_buf_get_wqe(&q->cq_fbc, ci) +
				 q->cqe_off);
		u8 op_own = READ_ONCE(cqe->op_own);
		u16 wqe_counter, delta;

		if ((op_own ^ (cq_cc >> q->cq_fbc.log_sz)) &
		    MLX5_CQE_OWNER_MASK)
			break;

		dma_rmb();
		cq_cc++;
		cqes++;

		if (unlikely((op_own >> 4) != MLX5_CQE_REQ)) {
			/* Error/flush CQE: release remaining in-flight WQEs */
			delta = (u16)(sq_pc - sq_cc);
			sq_cc = sq_pc;
			completed += delta;
			break;
		}

		wqe_counter = be16_to_cpu(cqe->wqe_counter);
		if (unlikely((u16)(wqe_counter - sq_cc) >=
			     (u16)(sq_pc - sq_cc)))
			break;

		/* 1 WQEBB == 1 packet */
		delta = (u16)(wqe_counter - sq_cc) + 1;
		sq_cc += delta;
		completed += delta;
	} while (cqes < BOURNE_MLX5_CQ_BUDGET);

	if (!cqes)
		return 0;

	q->cq_cc = cq_cc;
	q->mcq.cons_index = cq_cc;
	wmb();
	*q->cq_db.db = cpu_to_be32(cq_cc & 0xffffff);
	WRITE_ONCE(q->sq_cc, sq_cc);
	return completed;
}

static u32 bourne_mlx5_xmit_batch(void *hw_priv, const struct bourne_pkt *pkts,
				  u32 count)
{
	struct bourne_mlx5_sq *q = hw_priv;
	struct mlx5_wqe_ctrl_seg *last_cseg = NULL;
	u16 pc = q->sq_pc, cc = q->sq_cc, mask = q->sq_mask;
	u32 sq_sz = (u32)mask + 1;
	u32 sqn_shift = q->sqn << 8;
	__be32 mkey_be = q->mkey_be;
	bool inline_l2 = (q->min_inline != MLX5_INLINE_MODE_NONE);
	u32 i;

	for (i = 0; i < count; i++) {
		const struct bourne_pkt *pkt = &pkts[i];
		struct bourne_mlx5_wqe64 *wqe;
		struct mlx5_wqe_data_seg *dseg;
		u16 pi;
		u8 ds_cnt;

		if (unlikely((u16)(pc - cc) >= sq_sz))
			break;

		pi = pc & mask;
		wqe = mlx5_frag_buf_get_wqe(&q->sq_fbc, pi);
		wqe->ctrl.opmod_idx_opcode =
			cpu_to_be32(((u32)pc << 8) | MLX5_OPCODE_SEND);
		*(u64 *)&wqe->ctrl.signature = 0;
		*(u64 *)&wqe->eth = 0;
		wqe->eth.flow_table_metadata = 0;

		if (!inline_l2) {
			wqe->eth.inline_hdr.sz = 0;
			*(u16 *)wqe->eth.inline_hdr.start = 0;
			dseg = (struct mlx5_wqe_data_seg *)&wqe->pad[0];
			dseg->byte_count = cpu_to_be32(pkt->len);
			dseg->lkey = mkey_be;
			dseg->addr = cpu_to_be64(pkt->dma);
			ds_cnt = 3;
		} else {
			wqe->eth.inline_hdr.sz =
				cpu_to_be16(BOURNE_MLX5_L2_INLINE_LEN);
			*(u16 *)wqe->eth.inline_hdr.start = *(const u16 *)pkt->va;
			*(u64 *)&wqe->pad[0] = *(const u64 *)(pkt->va + 2);
			*(u64 *)&wqe->pad[8] = *(const u64 *)(pkt->va + 10);

			if (likely(pkt->len > BOURNE_MLX5_L2_INLINE_LEN)) {
				dseg = (struct mlx5_wqe_data_seg *)&wqe->pad[16];
				dseg->byte_count = cpu_to_be32(
					pkt->len - BOURNE_MLX5_L2_INLINE_LEN);
				dseg->lkey = mkey_be;
				dseg->addr = cpu_to_be64(
					pkt->dma + BOURNE_MLX5_L2_INLINE_LEN);
				ds_cnt = 4;
			} else {
				ds_cnt = 3;
			}
		}

		wqe->ctrl.qpn_ds = cpu_to_be32(sqn_shift | ds_cnt);
		last_cseg = &wqe->ctrl;
		pc++;
	}

	if (likely(last_cseg)) {
		WRITE_ONCE(q->sq_pc, pc);
		last_cseg->fm_ce_se = MLX5_WQE_CTRL_CQ_UPDATE;
		*q->sq_db.db = cpu_to_be32(pc);
		wmb();
		mlx5_write64((__be32 *)last_cseg, q->uar_bf);
	}

	return i;
}

static const struct bourne_ops bourne_mlx5_ops = {
	.match		= bourne_mlx5_match,
	.pool_size	= bourne_mlx5_pool_size,
	.open		= bourne_mlx5_open,
	.close		= bourne_mlx5_close,
	.reap		= bourne_mlx5_reap,
	.tx_room	= bourne_mlx5_tx_room,
	.has_inflight	= bourne_mlx5_has_inflight,
	.xmit_batch	= bourne_mlx5_xmit_batch,
};

#else /* !IS_ENABLED(CONFIG_MLX5_CORE) */

static bool bourne_mlx5_match_stub(struct net_device *dev)
{
	return false;
}

static u16 bourne_mlx5_pool_size_stub(struct net_device *dev)
{
	return 0;
}

static int bourne_mlx5_open_stub(struct net_device *dev, u16 qid,
				 struct bourne_txq_config *cfg,
				 void **hw_priv_out)
{
	return -EOPNOTSUPP;
}

static void bourne_mlx5_close_stub(struct net_device *dev, void *hw_priv) {}
static u32 bourne_mlx5_reap_stub(void *hw_priv) { return 0; }
static u32 bourne_mlx5_tx_room_stub(void *hw_priv) { return 0; }
static bool bourne_mlx5_has_inflight_stub(void *hw_priv) { return false; }
static u32 bourne_mlx5_xmit_stub(void *hw_priv, const struct bourne_pkt *pkts,
				 u32 count) { return 0; }

static const struct bourne_ops bourne_mlx5_ops = {
	.match		= bourne_mlx5_match_stub,
	.pool_size	= bourne_mlx5_pool_size_stub,
	.open		= bourne_mlx5_open_stub,
	.close		= bourne_mlx5_close_stub,
	.reap		= bourne_mlx5_reap_stub,
	.tx_room	= bourne_mlx5_tx_room_stub,
	.has_inflight	= bourne_mlx5_has_inflight_stub,
	.xmit_batch	= bourne_mlx5_xmit_stub,
};

#endif /* IS_ENABLED(CONFIG_MLX5_CORE) */

struct bourne_driver bourne_mlx5_drv = {
	.name	= "mlx5_core",
	.owner	= THIS_MODULE,
	.ops	= &bourne_mlx5_ops,
};
