// SPDX-License-Identifier: GPL-2.0-only
/*
 * What a holder has: the pool, each instance and this kernel itself hold
 * CPUs, PCI functions, platform devices and memory, and a struct
 * mk_resources is the record of them for one holder.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/list.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/slab.h>

#include "internal.h"

/*
 * Makes each change of what a holder has atomic, and a reader's copy
 * consistent. It does not order the moves themselves: offlining a CPU or
 * asking a running instance to take one takes far longer than this lock
 * may be held, and those are serialised by mk_overlay_mutex.
 */
DEFINE_MUTEX(mk_resources_lock);

void mk_resources_init(struct mk_resources *res)
{
	memset(&res->cpus, 0, sizeof(res->cpus));
	INIT_LIST_HEAD(&res->pci_devices);
	INIT_LIST_HEAD(&res->platform_devices);
	INIT_LIST_HEAD(&res->memory);
}

/* Forget the devices; where they are bound is not changed */
void mk_resources_free_devices(struct mk_resources *res)
{
	struct mk_platform_device *plat_dev, *plat_tmp;
	struct mk_pci_device *pci_dev, *pci_tmp;

	list_for_each_entry_safe(pci_dev, pci_tmp, &res->pci_devices, list) {
		list_del(&pci_dev->list);
		kfree(pci_dev);
	}
	list_for_each_entry_safe(plat_dev, plat_tmp, &res->platform_devices,
				 list) {
		list_del(&plat_dev->list);
		kfree(plat_dev);
	}
}

/* The memory is not this function's to give back: it must be gone already */
void mk_resources_free(struct mk_resources *res)
{
	WARN_ON(!list_empty(&res->memory));
	mk_resources_free_devices(res);
	kfree(res->cpus.ids);
	memset(&res->cpus, 0, sizeof(res->cpus));
}
