/* SPDX-License-Identifier: GPL-2.0 */
/*
 * bourne.h - Hardware-decoupled Kernel Sidecar TX Pool & NIC backend contract
 *
 * `bourne.ko` provides a container-native AF_INET socket protocol (zero char
 * devices, zero livepatches, zero sk_buff on the datapath). Each worker opens
 * an independent channel with private pinned UMEM, while `bourne.ko` manages
 * a per-NIC hardware TX queue pool (`K` queues, 1 pinned sidecar TX NAPI per
 * hardware queue) and dynamically steers channels across queues to prevent
 * single-queue congestion.
 *
 * Built-in NIC backends (`kernel/net/`) require ZERO stock driver edits and
 * implement only the mechanism-only operations in `struct bourne_ops`.
 */
#ifndef _BOURNE_SUBSYS_H_
#define _BOURNE_SUBSYS_H_

#include <linux/version.h>
#include <linux/types.h>
#include <linux/list.h>
#include <linux/module.h>
#include <linux/netdevice.h>

#define BOURNE_RING_DEPTH_DEFAULT	4096U
#define BOURNE_BATCH_SIZE		256U

struct bourne_pkt {
	dma_addr_t	dma;
	struct page	*page;		/* Underlying UMEM page */
	u32		page_off;	/* Byte offset inside `page` */
	u8		*va;		/* Kernel direct-map VA of frame start */
	u32		len;
};

struct bourne_txq_config {
	struct device		*dma_dev;	/* NULL => guest-physical identity map */
	struct pci_dev		*pdev;		/* Optional PCI dev for coherent check */
	unsigned long		dma_attrs;
	u32			hw_mtu;		/* 0 => dev->mtu + ETH_HLEN + VLAN_HLEN */
	u32			tx_reserve;	/* Headroom reserved for shared kernel stack */
	u16			min_pkt_len;	/* Default ETH_HLEN (14), or 18 for L2 inline */
	u16			shared_txq_idx;	/* netdev_get_tx_queue index if shared_txq_lock */
	bool			need_pkt_va;	/* Always populate pkt->va (e.g. L2 inline) */
	bool			shared_txq_lock;/* Serialize NAPI with __netif_tx_lock(txq) */
};

struct bourne_ops {
	bool (*match)(struct net_device *dev);
	u16  (*pool_size)(struct net_device *dev); /* Recommended default pool queue count */
	int  (*open)(struct net_device *dev, u16 qid,
		     struct bourne_txq_config *cfg, void **hw_priv_out);
	void (*close)(struct net_device *dev, void *hw_priv);
	u32  (*reap)(void *hw_priv);
	u32  (*tx_room)(void *hw_priv);
	bool (*has_inflight)(void *hw_priv);
	u32  (*xmit_batch)(void *hw_priv, const struct bourne_pkt *pkts,
			   u32 count);
};

struct bourne_driver {
	const char		*name;
	struct module		*owner;
	const struct bourne_ops	*ops;
	struct list_head	node;
};

int  bourne_register_driver(struct bourne_driver *drv);
void bourne_unregister_driver(struct bourne_driver *drv);

/* Built-in NIC backends linked into `bourne.ko` (`kernel/net/`) */
extern struct bourne_driver bourne_mlx5_drv;
extern struct bourne_driver bourne_i40e_drv;
extern struct bourne_driver bourne_virtnet_drv;

#endif /* _BOURNE_SUBSYS_H_ */
