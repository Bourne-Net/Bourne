// SPDX-License-Identifier: GPL-2.0
/*
 * main.c - Module entry, parameters, and NIC backend registry (`bourne.ko`)
 *
 * Ties together the 4 core subsystems of `bourne.ko`:
 *   - main.c     : module init/exit, parameters (`pool_queues`, `tx_cpus`),
 *                  and `struct bourne_driver` backend registry
 *   - pool.c     : per-NIC sidecar TX queue pool lifecycle & netdev notifier
 *   - datapath.c : CPU-pinned TX NAPI, CSD IPI wakeup, dynamic M:K steering,
 *                  live migration, and zero-skb batch xmit/reap engine
 *   - sock.c     : container-native AF_INET proto 253 socket layer & per-worker
 *                  pinned UMEM channel lifecycle (macvlan + src MAC guard)
 */

#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/init.h>
#include <net/protocol.h>

#include "internal.h"

unsigned int bourne_pool_queues;
module_param_named(pool_queues, bourne_pool_queues, uint, 0644);
MODULE_PARM_DESC(pool_queues,
		 "Max HW TX queues per NIC sidecar pool (0 = backend default)");

char *bourne_tx_cpus;
module_param_named(tx_cpus, bourne_tx_cpus, charp, 0644);
MODULE_PARM_DESC(tx_cpus,
		 "CPU list for sidecar TX NAPIs (default: NIC NUMA node CPUs)");

unsigned int bourne_reap_ns = BOURNE_REAP_TIMER_NS;
module_param_named(reap_ns, bourne_reap_ns, uint, 0644);
MODULE_PARM_DESC(reap_ns,
		 "Sidecar TX completion reap hrtimer interval in ns (default: 25000)");

static DEFINE_MUTEX(bourne_drv_lock);
static LIST_HEAD(bourne_drivers);

DEFINE_MUTEX(bourne_ctx_lock);
LIST_HEAD(bourne_pools);

struct bourne_driver *bourne_match_driver(struct net_device *dev)
{
	struct bourne_driver *drv;

	mutex_lock(&bourne_drv_lock);
	list_for_each_entry(drv, &bourne_drivers, node) {
		if (drv->ops && drv->ops->match && drv->ops->match(dev)) {
			if (try_module_get(drv->owner)) {
				mutex_unlock(&bourne_drv_lock);
				return drv;
			}
		}
	}
	mutex_unlock(&bourne_drv_lock);
	return NULL;
}

int bourne_register_driver(struct bourne_driver *drv)
{
	if (!drv || !drv->name || !drv->ops || !drv->ops->match ||
	    !drv->ops->open || !drv->ops->close || !drv->ops->reap ||
	    !drv->ops->tx_room || !drv->ops->has_inflight ||
	    !drv->ops->xmit_batch)
		return -EINVAL;

	mutex_lock(&bourne_drv_lock);
	list_add_tail(&drv->node, &bourne_drivers);
	mutex_unlock(&bourne_drv_lock);

	pr_info("registered NIC backend '%s'\n", drv->name);
	return 0;
}
EXPORT_SYMBOL_GPL(bourne_register_driver);

void bourne_unregister_driver(struct bourne_driver *drv)
{
	if (!drv)
		return;

	mutex_lock(&bourne_drv_lock);
	list_del_init(&drv->node);
	mutex_unlock(&bourne_drv_lock);

	pr_info("unregistered NIC backend '%s'\n", drv->name);
}
EXPORT_SYMBOL_GPL(bourne_unregister_driver);

static struct bourne_driver * const bourne_builtin_drivers[] = {
	&bourne_mlx5_drv,
	&bourne_i40e_drv,
	&bourne_virtnet_drv,
};

static int __init bourne_init(void)
{
	int i, err;

	BUILD_BUG_ON(sizeof(struct bourne_mmap_rings) != 128);
	BUILD_BUG_ON(sizeof(struct bourne_tx_desc) != 16);
	BUILD_BUG_ON(sizeof(struct sockaddr_bourne) != 16);

	err = register_netdevice_notifier(&bourne_netdev_nb);
	if (err)
		return err;

	err = proto_register(&bourne_proto, 1);
	if (err) {
		unregister_netdevice_notifier(&bourne_netdev_nb);
		return err;
	}

	for (i = 0; i < ARRAY_SIZE(bourne_builtin_drivers); i++) {
		err = bourne_register_driver(bourne_builtin_drivers[i]);
		if (err) {
			while (i--)
				bourne_unregister_driver(
					bourne_builtin_drivers[i]);
			proto_unregister(&bourne_proto);
			unregister_netdevice_notifier(&bourne_netdev_nb);
			return err;
		}
	}

	inet_register_protosw(&bourne_protosw);

	pr_info("AF_INET proto %u ready (sidecar TX pool, 0 livepatch, 0 chardev, 0 skb, %zu built-in NIC backends)\n",
		BOURNE_IPPROTO, ARRAY_SIZE(bourne_builtin_drivers));
	return 0;
}

static void __exit bourne_exit(void)
{
	int i;

	inet_unregister_protosw(&bourne_protosw);
	for (i = ARRAY_SIZE(bourne_builtin_drivers) - 1; i >= 0; i--)
		bourne_unregister_driver(bourne_builtin_drivers[i]);
	proto_unregister(&bourne_proto);
	unregister_netdevice_notifier(&bourne_netdev_nb);
}

module_init(bourne_init);
module_exit(bourne_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("Bourne Project");
MODULE_DESCRIPTION("Bourne hardware-decoupled Kernel Sidecar TX Pool engine");
