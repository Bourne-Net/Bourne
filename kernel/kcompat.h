/* SPDX-License-Identifier: GPL-2.0 */
/*
 * kcompat.h - Cross-kernel helpers (5.4 .. 7.x) for Bourne TX subsystem
 */
#ifndef _BOURNE_KCOMPAT_H_
#define _BOURNE_KCOMPAT_H_

#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/types.h>
#include <linux/mm.h>
#include <linux/pci.h>
#include <linux/dma-mapping.h>
#include <linux/netdevice.h>
#include <linux/hrtimer.h>
#include <linux/smp.h>
#include <linux/slab.h>
#include <linux/socket.h>
#include <linux/uaccess.h>

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
#include <linux/sockptr.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 10, 0)
#include <linux/dma-map-ops.h>
#else
#include <linux/dma-noncoherent.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0)
#include <linux/kprobes.h>
#else
#include <linux/kallsyms.h>
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 19, 0)
typedef struct sockaddr_unsized bourne_sockaddr_t;
#else
typedef struct sockaddr bourne_sockaddr_t;
#endif

#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 9, 0)
typedef sockptr_t bourne_sockptr_t;
static inline int bourne_copy_from_sockptr(void *dst, bourne_sockptr_t src,
					   size_t size)
{
	return copy_from_sockptr(dst, src, size);
}
#else
typedef char __user *bourne_sockptr_t;
static inline int bourne_copy_from_sockptr(void *dst, bourne_sockptr_t src,
					   size_t size)
{
	return copy_from_user(dst, src, size) ? -EFAULT : 0;
}
#endif

static inline void *bourne_lookup_symbol(const char *name)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 7, 0)
	struct kprobe kp = { .symbol_name = name };
	void *addr = NULL;

	if (register_kprobe(&kp) == 0) {
		addr = kp.addr;
		unregister_kprobe(&kp);
	}
	return addr;
#else
	return (void *)kallsyms_lookup_name(name);
#endif
}

static inline long bourne_pin_umem_pages(unsigned long uaddr, u32 npgs,
					 struct page **pgs)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
	return pin_user_pages_fast(uaddr, npgs, FOLL_WRITE, pgs);
#else
	return get_user_pages_fast(uaddr, npgs, FOLL_WRITE, pgs);
#endif
}

static inline void bourne_unpin_umem_pages(struct page **pgs, u32 npgs)
{
	if (!pgs || !npgs)
		return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 6, 0)
	unpin_user_pages(pgs, npgs);
#else
	{
		u32 i;

		for (i = 0; i < npgs; i++) {
			if (pgs[i])
				put_page(pgs[i]);
		}
	}
#endif
}

static inline bool bourne_dev_needs_dma_sync(struct device *dma_dev,
					     struct pci_dev *pdev)
{
	if (!dma_dev)
		return false;
	if (dev_is_dma_coherent(dma_dev) && (!pdev || !pdev->untrusted))
		return false;
	return true;
}

static inline void
bourne_napi_add_tx(struct net_device *dev, struct napi_struct *napi,
		   int (*poll)(struct napi_struct *, int))
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
	netif_napi_add_tx(dev, napi, poll);
#else
	netif_tx_napi_add(dev, napi, poll, NAPI_POLL_WEIGHT);
#endif
}

static inline void
bourne_hrtimer_setup(struct hrtimer *timer,
		     enum hrtimer_restart (*fn)(struct hrtimer *),
		     clockid_t clock_id, enum hrtimer_mode mode)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 13, 0)
	hrtimer_setup(timer, fn, clock_id, mode);
#else
	hrtimer_init(timer, clock_id, mode);
	timer->function = fn;
#endif
}

static inline void bourne_init_csd(call_single_data_t *csd,
				   smp_call_func_t func, void *info)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(5, 8, 0)
	INIT_CSD(csd, func, info);
#else
	csd->func = func;
	csd->info = info;
	csd->flags = 0;
#endif
}

static inline struct net_device *bourne_alloc_dummy_netdev(void)
{
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	return alloc_netdev_dummy(0);
#else
	struct net_device *dev = kzalloc(sizeof(*dev), GFP_KERNEL);

	if (!dev)
		return NULL;
	if (init_dummy_netdev(dev) != 0) {
		kfree(dev);
		return NULL;
	}
	return dev;
#endif
}

static inline void bourne_free_dummy_netdev(struct net_device *dev)
{
	if (!dev)
		return;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 10, 0)
	free_netdev(dev);
#else
	kfree(dev);
#endif
}

#endif /* _BOURNE_KCOMPAT_H_ */
