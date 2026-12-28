// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel Resource Hotplug Management
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * This module handles CPU and memory hotplugging operations for
 * multikernel instances. It registers IPI callbacks to handle resource
 * addition/removal requests and performs the actual hotplug operations.
 *
 * The code is designed to work on both host and spawn kernels:
 * - Host kernel removes resources before transferring to spawn kernel
 * - Spawn kernel adds resources after receiving them from host kernel
 */

#define pr_fmt(fmt) "Multikernel hotplug: " fmt

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/cpu.h>
#include <linux/memory.h>
#include <linux/memory_hotplug.h>
#include <linux/node.h>
#include <linux/slab.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/multikernel.h>
#include <linux/pci.h>
#include <linux/property.h>
#include "internal.h"

static const char mk_mem_resource_name[] = "System RAM (multikernel)";

/*
 * CPU Hotplug Operations
 */
/*
 * Ownership tracking for this kernel's own hotplug: mk_self->res.cpus
 * is the set of CPUs this kernel owns, in the host and in spawn kernels
 * alike. A CPU comes from, or goes to, the pool this kernel manages, or
 * another kernel, for which the holder is NULL.
 *
 * Each call site reports the accounting into @moved: the caller's
 * journal only records a move the bookkeeping confirms.
 */
static void mk_account_cpu_online(mk_phys_cpu_t cpu_id,
				  struct mk_resources *from, bool *moved)
{
	*moved = true;

	if (mk_cpus_move_one(from, &mk_self->res, cpu_id))
		pr_warn("Failed to track CPU %llu\n", cpu_id);
}

static void mk_account_cpu_offline(mk_phys_cpu_t cpu_id,
				   struct mk_resources *to, bool *moved)
{
	struct mk_resources *self = &mk_self->res;

	*moved = true;

	/* The set does not see a CPU that sysfs brought online */
	if (mk_cpus_move_one(mk_cpus_held(self, cpu_id) ? self : NULL, to,
			     cpu_id))
		pr_warn("Failed to track CPU %llu\n", cpu_id);
}

/**
 * Search present CPUs (not possible CPUs) to find the logical CPU with matching
 * physical ID. Using present CPUs is important because topology can change during
 * multikernel operations, and we only care about CPUs that are actually present.
 */
static int mk_cpu_to_logical(mk_phys_cpu_t cpu_id)
{
	int cpu;

	for_each_present_cpu(cpu) {
		if (arch_cpu_physical_id(cpu) == cpu_id)
			return cpu;
	}

	return -EINVAL;
}

static int mk_do_cpu_add(mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags,
			 struct mk_resources *from, bool *moved)
{
	int logical_cpu;
	int ret;

	*moved = false;

	logical_cpu = mk_cpu_to_logical(cpu_id);
	if (logical_cpu < 0) {
		/*
		 * Not present: this pool CPU has never run here (or was
		 * removed earlier). It was enumerated at boot from the host
		 * tree's cpus list, so it has a logical slot in the possible
		 * map; mark it present again before onlining.
		 */
		logical_cpu = arch_cpu_from_physical_id(cpu_id);
		if (logical_cpu < 0) {
			pr_err("CPU %llu is not in this kernel's pool\n",
			       cpu_id);
			return -ENODEV;
		}
		set_cpu_present(logical_cpu, true);
	}

	if (cpu_online(logical_cpu)) {
		pr_warn("CPU %d (phys %llu) already online\n",
			logical_cpu, cpu_id);
		mk_account_cpu_online(cpu_id, from, moved);
		return 0;
	}

	/*
	 * Udev may online a CPU as soon as its device is announced, which
	 * register_cpu() does before get_cpu_device() finds it.
	 */
	lock_device_hotplug();
	if (!get_cpu_device(logical_cpu)) {
		struct cpu *c = &per_cpu(cpu_devices, logical_cpu);
		c->hotpluggable = true;
		ret = register_cpu(c, logical_cpu);
		if (ret) {
			unlock_device_hotplug();
			pr_err("Failed to register CPU %d: %d\n",
			       logical_cpu, ret);
			return ret;
		}
	}
	ret = device_online(get_cpu_device(logical_cpu));
	unlock_device_hotplug();
	if (ret < 0) {
		pr_err("Failed to add CPU %d (phys %llu): %d\n",
		       logical_cpu, cpu_id, ret);
		return ret;
	}

	mk_account_cpu_online(cpu_id, from, moved);

	pr_info("Successfully added CPU %d (phys %llu)\n", logical_cpu, cpu_id);
	return 0;
}

static int mk_do_cpu_remove(mk_phys_cpu_t cpu_id, struct mk_resources *to,
			    bool *moved)
{
	int logical_cpu;
	int ret;

	*moved = false;

	logical_cpu = mk_cpu_to_logical(cpu_id);
	if (logical_cpu < 0) {
		pr_err("Physical CPU %llu not found\n", cpu_id);
		return -ENODEV;
	}

	if (!cpu_online(logical_cpu)) {
		pr_warn("CPU %d (phys %llu) already offline\n",
			logical_cpu, cpu_id);
		mk_account_cpu_offline(cpu_id, to, moved);
		return 0;
	}

	if (!arch_cpu_is_hotpluggable(logical_cpu)) {
		pr_err("CPU %llu cannot leave this kernel\n", cpu_id);
		return -EINVAL;
	}

	ret = depart_cpu(logical_cpu);
	if (ret < 0) {
		pr_err("Failed to remove CPU %d (phys %llu): %d\n",
		       logical_cpu, cpu_id, ret);
		return ret;
	}

	mk_account_cpu_offline(cpu_id, to, moved);

	/*
	 * Clear CPU from present mask to prevent host kernel from trying
	 * to interact with it after spawn kernel takes over.
	 */
	set_cpu_present(logical_cpu, false);

	pr_info("Successfully removed CPU %d (phys %llu)\n", logical_cpu, cpu_id);
	return 0;
}

/*
 * Memory Hotplug Operations
 */

/*
 * Memory a host may take back stays movable, so that nothing pins it.
 * What the sender marks normal is this kernel's for good, such as what a
 * successor adopts from its fenced predecessor, and serves every kernel
 * allocation as boot memory does.
 */
static int mk_online_memory_block(struct memory_block *mem, void *arg)
{
	int online_type = *(int *)arg;
	bool movable = online_type == MMOP_ONLINE_MOVABLE;
	int ret;

	if (mem->state == MEM_ONLINE) {
		if (mem->zone && (zone_idx(mem->zone) == ZONE_MOVABLE) == movable)
			return 0;
		/* An auto-online policy chose the other zone */
		ret = device_offline(&mem->dev);
		if (ret < 0)
			return ret;
	}

	mem->online_type = online_type;
	return device_online(&mem->dev);
}

/*
 * Whole memory blocks are added with their memmap on the memory itself,
 * so that a small kernel can take on far more memory than its own RAM
 * has room to describe; the parts of blocks at either end of a range are
 * added in subsections.
 */
struct mk_mem_piece {
	u64 start;
	u64 size;
	bool blocks;
};

static int mk_mem_pieces(u64 start, u64 size, struct mk_mem_piece *piece)
{
	const u64 block = memory_block_size_bytes();
	const u64 end = start + size;
	const u64 mid_start = min(ALIGN(start, block), end);
	const u64 mid_end = max(ALIGN_DOWN(end, block), mid_start);
	int n = 0;

	if (mid_start > start)
		piece[n++] = (struct mk_mem_piece){ start, mid_start - start, false };
	if (mid_end > mid_start)
		piece[n++] = (struct mk_mem_piece){ mid_start, mid_end - mid_start, true };
	if (end > mid_end)
		piece[n++] = (struct mk_mem_piece){ mid_end, end - mid_end, false };
	return n;
}

static int mk_mem_piece_add(int nid, const struct mk_mem_piece *piece, int online_type)
{
	int ret;

	if (!piece->blocks)
		return add_and_online_subsections(nid, piece->start, piece->size,
						  online_type, mk_mem_resource_name);

	ret = add_memory_driver_managed(nid, piece->start, piece->size,
					mk_mem_resource_name,
					MHP_MEMMAP_ON_MEMORY);
	if (ret < 0)
		return ret;

	ret = walk_memory_blocks(piece->start, piece->size, &online_type,
				 mk_online_memory_block);
	if (ret < 0)
		offline_and_remove_memory(piece->start, piece->size);
	return ret;
}

static int mk_mem_piece_remove(const struct mk_mem_piece *piece)
{
	if (piece->blocks)
		return offline_and_remove_memory(piece->start, piece->size);
	return offline_and_remove_subsections(piece->start, piece->size);
}

/*
 * The payload carries the node as u32, so an unspecified node arrives as
 * (u32)NUMA_NO_NODE. Anything outside the node range would index the node
 * mask out of bounds.
 */
static int mk_mem_node(u32 numa_node)
{
	int nid = (int)numa_node;

	if (nid < 0 || nid >= MAX_NUMNODES) {
		if (numa_node != (u32)NUMA_NO_NODE)
			pr_warn("NUMA node %u out of range, using node 0\n",
				numa_node);
		return 0;
	}

	if (!node_online(nid) && try_online_node(nid) < 0) {
		pr_warn("Failed to online node %d, using node 0\n",
			nid);
		return 0;
	}

	return nid;
}

static int mk_do_mem_add(u64 start_pfn, u64 nr_pages, u32 numa_node,
			 u32 mem_type, bool *moved)
{
	struct mk_mem_piece piece[3];
	int ret, i, n;
	int nid, online_type;
	u64 phys_addr;
	u64 size;

	*moved = false;

	phys_addr = PFN_PHYS(start_pfn);
	size = PFN_PHYS(nr_pages);

	online_type = mem_type & MK_MEM_NORMAL ? MMOP_ONLINE_KERNEL : MMOP_ONLINE_MOVABLE;

	if (!IS_ALIGNED(phys_addr | size, MHP_SUBSECTIONS_ALIGN)) {
		pr_err("Memory 0x%llx+0x%llx not aligned to 0x%lx\n",
		       phys_addr, size, MHP_SUBSECTIONS_ALIGN);
		return -EINVAL;
	}

	nid = mk_mem_node(numa_node);
	n = mk_mem_pieces(phys_addr, size, piece);
	for (i = 0; i < n; i++) {
		ret = mk_mem_piece_add(nid, &piece[i], online_type);
		if (ret < 0) {
			pr_err("Failed to add memory at 0x%llx: %d\n",
			       piece[i].start, ret);
			while (i--)
				mk_mem_piece_remove(&piece[i]);
			return ret;
		}
	}

	*moved = true;
	return 0;
}

static int mk_do_mem_remove(u64 start_pfn, u64 nr_pages, bool *moved)
{
	struct mk_mem_piece piece[3];
	struct page *page;
	int ret, i, n, nid, online_type;
	u64 phys_addr;
	u64 size;

	*moved = false;

	phys_addr = PFN_PHYS(start_pfn);
	size = PFN_PHYS(nr_pages);

	if (!IS_ALIGNED(phys_addr | size, MHP_SUBSECTIONS_ALIGN)) {
		pr_err("Memory 0x%llx+0x%llx not aligned to 0x%lx\n",
		       phys_addr, size, MHP_SUBSECTIONS_ALIGN);
		return -EINVAL;
	}

	page = pfn_to_online_page(start_pfn);
	if (!page)
		return -EINVAL;
	nid = page_to_nid(page);
	online_type = page_zonenum(page) == ZONE_MOVABLE ? MMOP_ONLINE_MOVABLE : MMOP_ONLINE_KERNEL;

	n = mk_mem_pieces(phys_addr, size, piece);
	for (i = 0; i < n; i++) {
		ret = mk_mem_piece_remove(&piece[i]);
		if (ret < 0) {
			pr_err("Failed to remove memory at 0x%llx: %d\n",
			       piece[i].start, ret);
			while (i--)
				mk_mem_piece_add(nid, &piece[i], online_type);
			return ret;
		}
	}

	*moved = true;
	return 0;
}

/*
 * PCI Device Hotplug Operations
 */

#ifdef CONFIG_PCI
/* Only an explicit override displaces a driver this kernel is already using */
static int mk_device_bind_to(struct pci_dev *pdev, const char *name)
{
	struct device_driver *drv;
	int ret;

	if (pdev->dev.driver)
		device_release_driver(&pdev->dev);

	ret = driver_set_override(&pdev->dev, &pdev->driver_override, name,
				  strlen(name));
	if (ret < 0)
		return ret;

	drv = driver_find(name, &pci_bus_type);
	if (!drv) {
		pci_err(pdev, "Driver %s not found\n", name);
		return -ENOENT;
	}

	return device_driver_attach(drv, &pdev->dev);
}

/* A device coming back from the pool arrives driverless */
static int mk_device_bind_default(struct pci_dev *pdev)
{
	int ret;

	if (pdev->dev.driver)
		return 0;

	/* An override left by an earlier move stops the default driver matching */
	if (pdev->driver_override) {
		ret = driver_set_override(&pdev->dev, &pdev->driver_override, "", 0);
		if (ret < 0)
			return ret;
	}

	/*
	 * Bind as the bus would, so that user space holding drivers off
	 * with drivers_autoprobe can prepare the device first.
	 */
	device_initial_probe(&pdev->dev);
	return 0;
}

static int mk_do_device_add(u16 domain, u8 bus, u8 devfn,
			    const char *driver_override, u32 flags, bool *moved)
{
	struct pci_dev *pdev;
	int ret;

	*moved = false;

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (!pdev) {
		pr_err("PCI device %04x:%02x:%02x.%x not found\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return -ENODEV;
	}

	ret = mk_lease_unbind(pdev);
	if (ret) {
		pci_err(pdev, "still in use by an instance: %d\n",
			ret);
		goto out;
	}

	if (driver_override && driver_override[0])
		ret = mk_device_bind_to(pdev, driver_override);
	else
		ret = mk_device_bind_default(pdev);
	if (ret) {
		pci_err(pdev, "not bound in this kernel: %d\n",
			ret);
		goto out;
	}
	*moved = true;
out:
	pci_dev_put(pdev);
	return ret;
}

static int mk_do_device_remove(u16 domain, u8 bus, u8 devfn, bool *moved)
{
	struct pci_dev *pdev;
	int ret = 0;

	*moved = false;

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (!pdev) {
		pr_err("PCI device %04x:%02x:%02x.%x not found\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return -ENODEV;
	}

	/* Never lent, so its driver stays */
	if (pci_is_bridge(pdev)) {
		pci_err(pdev, "a bridge stays with this kernel\n");
		ret = -EINVAL;
		goto out;
	}

	/* Already let go of: the stub's remove would end a lease under its instance */
	if (mk_lease_held(pdev))
		goto out;

	if (pdev->dev.driver)
		device_release_driver(&pdev->dev);

	/*
	 * Held, so that no driver of this kernel takes it back by itself.
	 * One that cannot be held is not let go of: it goes back to them.
	 */
	ret = mk_lease_bind(pdev);
	if (ret) {
		pci_err(pdev, "not held for instances: %d\n", ret);
		mk_device_bind_default(pdev);
		goto out;
	}
	*moved = true;
out:
	pci_dev_put(pdev);
	return ret;
}
#else
static int mk_do_device_add(u16 domain, u8 bus, u8 devfn,
			    const char *driver_override, u32 flags, bool *moved)
{
	return -EOPNOTSUPP;
}

static int mk_do_device_remove(u16 domain, u8 bus, u8 devfn, bool *moved)
{
	return -EOPNOTSUPP;
}
#endif

/*
 * Requests from another kernel
 */

static int mk_hotplug_device_add(struct mk_device_resource_payload *dev)
{
	bool moved;
	int ret;

	/* The sender is another kernel: its strings end where this one says */
	dev->driver_override[sizeof(dev->driver_override) - 1] = '\0';
	dev->label[sizeof(dev->label) - 1] = '\0';

	if (mk_parent()) {
		ret = mk_pcifront_add_function(dev->domain, dev->bus, dev->devfn,
					       dev->vendor, dev->device,
					       dev->label, &dev->bus_desc);
		if (ret)
			return ret;
	}

	return mk_do_device_add(dev->domain, dev->bus, dev->devfn,
				dev->driver_override, dev->flags, &moved);
}

static int mk_hotplug_run(u32 operation, void *payload, u32 payload_len)
{
	struct mk_cpu_resource_payload *cpu = payload;
	struct mk_mem_resource_payload *mem = payload;
	struct mk_device_resource_payload *dev = payload;
	size_t size;
	bool moved;

	switch (operation) {
	case MK_RES_CPU_ADD:
	case MK_RES_CPU_REMOVE:
		size = sizeof(*cpu);
		break;
	case MK_RES_MEM_ADD:
	case MK_RES_MEM_REMOVE:
		size = sizeof(*mem);
		break;
	case MK_RES_DEVICE_ADD:
	case MK_RES_DEVICE_REMOVE:
		size = sizeof(*dev);
		break;
	default:
		return -EINVAL;
	}
	if (payload_len < size)
		return -EINVAL;

	switch (operation) {
	case MK_RES_CPU_ADD:
		return mk_do_cpu_add(cpu->cpu_id, cpu->numa_node, cpu->flags,
				     NULL, &moved);
	case MK_RES_CPU_REMOVE:
		return mk_do_cpu_remove(cpu->cpu_id, NULL, &moved);
	case MK_RES_MEM_ADD:
		return mk_do_mem_add(mem->start_pfn, mem->nr_pages,
				     mem->numa_node, mem->mem_type, &moved);
	case MK_RES_MEM_REMOVE:
		return mk_do_mem_remove(mem->start_pfn, mem->nr_pages, &moved);
	case MK_RES_DEVICE_ADD:
		return mk_hotplug_device_add(dev);
	case MK_RES_DEVICE_REMOVE:
		return mk_do_device_remove(dev->domain, dev->bus, dev->devfn,
					   &moved);
	default:
		return -EINVAL;
	}
}

static void mk_resource_msg_handler(struct mk_instance *from, u32 msg_type, u32 subtype,
				    u64 seq, void *payload, u32 payload_len, void *ctx)
{
	int result = -EPERM;

	/* Only the kernel that spawned this one says what it runs on */
	if (from == mk_parent())
		result = mk_hotplug_run(subtype, payload, payload_len);
	mk_reply(from, MK_MSG_RESOURCE, subtype, seq, &result, sizeof(result));
}

/*
 * Initialization and Cleanup
 */

/**
 * mk_hotplug_init - Initialize multikernel hotplug subsystem
 *
 * Registers message handlers for resource management operations.
 * This should be called during multikernel initialization.
 *
 * Returns 0 on success, negative error code on failure
 */
int __init mk_hotplug_init(void)
{
	int ret;

	/* Register handler for resource management messages */
	ret = mk_register_msg_handler(MK_MSG_RESOURCE, mk_resource_msg_handler, NULL);
	if (ret < 0) {
		pr_err("Failed to register the message handler: %d\n", ret);
		return ret;
	}

	return 0;
}

/**
 * mk_hotplug_cleanup - Cleanup multikernel hotplug subsystem
 */
void mk_hotplug_cleanup(void)
{
	mk_unregister_msg_handler(MK_MSG_RESOURCE, mk_resource_msg_handler);
}

/**
 * mk_pool_cpu_add - Move a CPU of this kernel into its assignable pool
 * @cpu_id: Physical CPU ID
 * @moved: Set when the accounting recorded the CPU moving into the pool
 *
 * Only meaningful in a kernel that manages a pool.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_pool_cpu_add(mk_phys_cpu_t cpu_id, bool *moved)
{
	int logical_cpu;
	int ret;

	*moved = false;

	/* Already there, and never this kernel's to give */
	if (mk_arch_cpu_unclaimed(cpu_id))
		return 0;

	/*
	 * An offline CPU never reaches the park loop, so the pool would
	 * record a CPU nothing can ever wake.
	 */
	logical_cpu = mk_cpu_to_logical(cpu_id);
	if (logical_cpu < 0 || !cpu_online(logical_cpu)) {
		pr_err("CPU %llu must be online to join the pool\n",
		       cpu_id);
		return -EINVAL;
	}

	/*
	 * The pool set is the record of which CPUs are parked, so the add
	 * below must not be able to fail: grow it while the CPU is still
	 * ours to keep.
	 */
	ret = mk_cpus_reserve(&mk_pool, 1);
	if (ret)
		return ret;

	/* Once parked, the CPU is assignable again */
	return mk_do_cpu_remove(cpu_id, &mk_pool, moved);
}

static bool mk_instance_holds_cpu(mk_phys_cpu_t cpu_id)
{
	struct mk_instance *instance;
	int id;
	bool held = false;

	mutex_lock(&mk_instance_mutex);
	idr_for_each_entry(&mk_instance_idr, instance, id) {
		if (instance == mk_self)
			continue;
		if (mk_cpus_held(&instance->res, cpu_id)) {
			held = true;
			break;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	return held;
}

/**
 * mk_pool_cpu_remove - Take a free pool CPU back into this kernel
 * @cpu_id: Physical CPU ID
 * @numa_node: NUMA node to online the CPU on
 * @flags: Additional flags
 * @moved: Set when the accounting recorded the CPU leaving the pool
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_pool_cpu_remove(mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags,
		       bool *moved)
{
	*moved = false;

	if (!mk_cpus_held(&mk_pool, cpu_id)) {
		if (!mk_instance_holds_cpu(cpu_id))
			return -ENOENT;
		pr_err("CPU %llu is lent to an instance\n",
		       cpu_id);
		return -EBUSY;
	}

	if (mk_arch_cpu_unclaimed(cpu_id)) {
		pr_err("CPU %llu is not one this kernel can run on\n",
		       cpu_id);
		return -EINVAL;
	}

	/* Once online, it is an ordinary CPU of this kernel */
	return mk_do_cpu_add(cpu_id, numa_node, flags, &mk_pool, moved);
}

/**
 * mk_pool_device_add - Move a PCI device of this kernel into its pool
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @label: Name the device had in this kernel, NULL for none
 * @moved: Set when the device is the pool's on return
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_pool_device_add(u16 domain, u8 bus, u8 devfn, const char *label,
		       bool *moved)
{
	struct pci_dev *pdev;
	int ret;

	*moved = false;

	/* Already free in the pool */
	if (mk_pci_held(&mk_pool, domain, bus, devfn))
		return 0;

	/* Lent, or kept with nobody: not this kernel's to give */
	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (pdev && mk_lease_held(pdev)) {
		pr_err("%04x:%02x:%02x.%x is not this kernel's to give\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		ret = -EBUSY;
		goto out;
	}

	ret = mk_do_device_remove(domain, bus, devfn, moved);
	if (ret)
		goto out;

	if (label && label[0])
		ret = mk_lease_label(pdev, label);
	if (!ret)
		ret = mk_pci_insert(&mk_pool, domain, bus, devfn);
	if (ret == -EEXIST)
		ret = 0;
	if (ret) {
		/* Untracked, the device would belong to neither side */
		pr_err("device %04x:%02x:%02x.%x not taken into the pool: %d\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn), ret);
		if (!mk_do_device_add(domain, bus, devfn, NULL, 0, moved))
			*moved = false;
		else
			pr_err("device %04x:%02x:%02x.%x could not be rebound to this kernel\n",
			       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
	} else {
		*moved = true;
	}
out:
	pci_dev_put(pdev);
	return ret;
}

static bool mk_instance_holds_device(u16 domain, u8 bus, u8 devfn)
{
	struct mk_instance *instance;
	int id;
	bool held = false;

	mutex_lock(&mk_instance_mutex);
	idr_for_each_entry(&mk_instance_idr, instance, id) {
		if (instance == mk_self)
			continue;
		if (mk_pci_held(&instance->res, domain, bus, devfn)) {
			held = true;
			break;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	return held;
}

/**
 * mk_pool_device_remove - Take a free pool PCI device back into this kernel
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @driver_override: Target driver name for binding (can be NULL)
 * @flags: Additional flags
 * @moved: Set when the accounting no longer holds the device in the pool
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_pool_device_remove(u16 domain, u8 bus, u8 devfn,
			  const char *driver_override, u32 flags, bool *moved)
{
	*moved = false;

	if (!mk_pci_held(&mk_pool, domain, bus, devfn)) {
		if (!mk_instance_holds_device(domain, bus, devfn))
			return -ENOENT;
		pr_err("device %04x:%02x:%02x.%x is lent to an instance\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return -EBUSY;
	}

	/* Released, it leaves the pool by itself */
	return mk_do_device_add(domain, bus, devfn, driver_override, flags,
				moved);
}

/*
 * Moves between this kernel, or the pool it manages, and an instance. An
 * instance that is not running is only told apart from one that is by
 * what has to happen: its record changes, and nobody is asked.
 */

#define MK_HOTPLUG_TIMEOUT_MS	10000

/* Ask a running instance and wait for its answer */
static int mk_hotplug_request(struct mk_instance *instance, u32 operation,
			      void *payload, u32 payload_len)
{
	int result, ret;
	struct mk_request req = {
		.msg_type = MK_MSG_RESOURCE,
		.subtype = operation,
		.payload = payload,
		.payload_len = payload_len,
		.reply = &result,
		.reply_len = sizeof(result),
	};

	ret = mk_request(instance, &req, MK_HOTPLUG_TIMEOUT_MS);
	if (ret)
		return ret;
	/* Its kernel's word, and not an errno this one has to make sense of */
	return result > 0 ? -EIO : result;
}

static int mk_stopped_cpu_remove(struct mk_instance *instance,
				 mk_phys_cpu_t cpu_id, bool *moved)
{
	int ret;

	*moved = false;

	/* The instance may have been started since its state was read */
	ret = mk_arch_confirm_parked(cpu_id);
	if (ret < 0) {
		pr_err("CPU %llu of instance %d is not parked: %d\n",
		       cpu_id, instance->id, ret);
		return ret;
	}

	ret = mk_cpus_move_one(&instance->res, &mk_pool, cpu_id);
	*moved = !ret;
	return ret;
}

static int mk_running_cpu_remove(struct mk_instance *instance,
				 mk_phys_cpu_t cpu_id, bool *moved)
{
	struct mk_cpu_resource_payload payload = {
		.cpu_id = cpu_id,
	};
	int ret;

	*moved = false;

	/* The pool set must be able to take the CPU once it parks */
	ret = mk_cpus_reserve(&mk_pool, 1);
	if (ret)
		return ret;

	ret = mk_hotplug_request(instance, MK_RES_CPU_REMOVE, &payload,
				 sizeof(payload));
	if (ret < 0) {
		/*
		 * No answer is not no removal: its kernel may still be
		 * working on it, so the caller records the CPU as moved
		 * and the rollback finds where it ended up.
		 */
		if (ret == -ETIMEDOUT)
			*moved = true;
		return ret;
	}

	/* Offline in its kernel before it has parked; until then it stays */
	ret = mk_arch_confirm_parked(cpu_id);
	if (ret < 0) {
		pr_err("CPU %llu offline in instance %d but not parked: %d\n",
		       cpu_id, instance->id, ret);
		return ret;
	}

	mk_instance_forbid_cpu_msi(instance, cpu_id);
	ret = mk_cpus_move_one(&instance->res, &mk_pool, cpu_id);
	*moved = !ret;
	return ret;
}

/**
 * mk_send_cpu_remove - Take a CPU from an instance
 * @instance_id: Target instance ID
 * @cpu_id: Physical CPU ID to remove
 * @moved: Set when the CPU is recorded as leaving the instance
 *
 * Returns: 0 on success, negative error code on failure or timeout
 */
int mk_send_cpu_remove(int instance_id, mk_phys_cpu_t cpu_id, bool *moved)
{
	struct mk_instance *instance;
	int ret;

	*moved = false;

	if (instance_id == mk_self->id)
		return !mk_pool_empty() ? mk_pool_cpu_add(cpu_id, moved) :
					  mk_do_cpu_remove(cpu_id, NULL, moved);

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state == MK_STATE_ACTIVE)
		ret = mk_running_cpu_remove(instance, cpu_id, moved);
	else
		ret = mk_stopped_cpu_remove(instance, cpu_id, moved);

	mk_instance_put(instance);
	return ret;
}

static int mk_running_cpu_add(struct mk_instance *instance, mk_phys_cpu_t cpu_id,
			      u32 numa_node, u32 flags, bool *moved)
{
	struct mk_cpu_resource_payload payload = {
		.cpu_id = cpu_id,
		.numa_node = numa_node,
		.flags = flags,
	};
	int ret;

	*moved = false;

	if (!mk_cpus_held(&mk_pool, cpu_id)) {
		pr_err("CPU %llu is not in this kernel's pool\n",
		       cpu_id);
		return -EBUSY;
	}

	/* The instance's kernel has that CPU disabled, and cannot say why */
	if (!mk_cpu_set_empty(&instance->res.cpus) &&
	    !mk_cpus_same_kind(cpu_id, mk_cpu_set_first(&instance->res.cpus))) {
		pr_err("CPU %llu is not of the same kind as the CPUs of instance %d\n",
		       cpu_id, instance->id);
		return -EINVAL;
	}

	/* The pool set must be able to take the CPU back once it parks */
	ret = mk_cpus_reserve(&mk_pool, 1);
	if (ret)
		return ret;

	/* The instance may aim MSIs at the CPU as soon as it has it */
	ret = mk_instance_allow_cpu_msi(instance, cpu_id);
	if (ret)
		return ret;

	/* Its kernel may run on the CPU from the moment it is asked */
	ret = mk_instance_take_cpu(instance, cpu_id);
	if (ret)
		goto forbid;
	*moved = true;

	ret = mk_hotplug_request(instance, MK_RES_CPU_ADD, &payload,
				 sizeof(payload));
	if (!ret)
		return 0;

	/* Whatever it answered, its kernel may have onlined the CPU anyway */
	if (mk_arch_confirm_parked(cpu_id)) {
		pr_err("CPU %llu not added to instance %d but not parked: it stays with the instance\n",
		       cpu_id, instance->id);
		return ret;
	}
	mk_cpus_move_one(&instance->res, &mk_pool, cpu_id);
	*moved = false;

forbid:
	mk_instance_forbid_cpu_msi(instance, cpu_id);
	return ret;
}

/**
 * mk_send_cpu_add - Give a CPU to an instance
 * @instance_id: Target instance ID
 * @cpu_id: Physical CPU ID to add
 * @numa_node: NUMA node for the CPU
 * @flags: Additional flags
 * @moved: Set when the CPU is recorded as the instance's
 *
 * Returns: 0 on success, negative error code on failure or timeout
 */
int mk_send_cpu_add(int instance_id, mk_phys_cpu_t cpu_id, u32 numa_node,
		    u32 flags, bool *moved)
{
	struct mk_instance *instance;
	int ret;

	*moved = false;

	if (instance_id == mk_self->id) {
		if (!mk_pool_empty())
			return mk_pool_cpu_remove(cpu_id, numa_node, flags,
						  moved);
		return mk_do_cpu_add(cpu_id, numa_node, flags, NULL, moved);
	}

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state == MK_STATE_ACTIVE) {
		ret = mk_running_cpu_add(instance, cpu_id, numa_node, flags,
					 moved);
	} else {
		ret = mk_instance_take_cpu(instance, cpu_id);
		*moved = !ret;
	}

	mk_instance_put(instance);
	return ret;
}

/* Nothing of this kernel reaches a range the instance no longer uses */
static void mk_instance_unreach_memory(struct mk_instance *instance,
				       phys_addr_t start, size_t size)
{
	mk_instance_unmap_devices(instance, start, size);
	mk_grant_remove(instance, start, size);
	mk_virtio_memory_changed(instance, start, size);
}

/* The range is already the instance's; on failure it is not any more */
static int mk_running_mem_add(struct mk_instance *instance,
			      struct mk_mem_resource_payload *payload,
			      bool *moved)
{
	phys_addr_t start = PFN_PHYS(payload->start_pfn);
	size_t size = PFN_PHYS(payload->nr_pages);
	int ret;

	/* Its devices must reach the memory by the time the instance uses it */
	ret = mk_instance_map_devices(instance, start, size);
	if (ret < 0)
		goto remove;
	mk_virtio_memory_changed(instance, start, size);

	ret = mk_hotplug_request(instance, MK_RES_MEM_ADD, payload,
				 sizeof(*payload));
	/* Without an answer the kernel may still add it, so it stays its own */
	if (!ret || ret == -ETIMEDOUT)
		return ret;

	mk_instance_unreach_memory(instance, start, size);
remove:
	mk_instance_remove_memory_region(instance, start, size);
	*moved = false;
	return ret;
}

/**
 * mk_send_mem_add - Give a range of memory to an instance
 * @instance_id: Target instance ID
 * @start_pfn: Starting page frame number
 * @nr_pages: Number of pages
 * @numa_node: NUMA node ID
 * @mem_type: Memory type
 * @moved: Set when the range is recorded as the instance's
 *
 * The range is taken from the pool for the instance first, so that it
 * must be free pool memory and no other instance can be given it; for an
 * instance that is not running, that is all.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_send_mem_add(int instance_id, u64 start_pfn, u64 nr_pages,
		    u32 numa_node, u32 mem_type, bool *moved)
{
	struct mk_mem_resource_payload payload = {
		.start_pfn = start_pfn,
		.nr_pages = nr_pages,
		.numa_node = numa_node,
		.mem_type = mem_type,
	};
	struct mk_instance *instance;
	int ret;

	*moved = false;

	if (instance_id == mk_self->id)
		return mk_do_mem_add(start_pfn, nr_pages, numa_node, mem_type,
				     moved);

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	/* Before the running kernel takes the memory on, not after */
	ret = mk_instance_add_memory_region(instance, PFN_PHYS(start_pfn),
					    PFN_PHYS(nr_pages));
	if (!ret) {
		*moved = true;
		if (instance->state == MK_STATE_ACTIVE)
			ret = mk_running_mem_add(instance, &payload, moved);
	}

	mk_instance_put(instance);
	return ret;
}

static int mk_running_mem_remove(struct mk_instance *instance, u64 start_pfn,
				 u64 nr_pages, bool *moved)
{
	struct mk_mem_resource_payload payload = {
		.start_pfn = start_pfn,
		.nr_pages = nr_pages,
	};
	phys_addr_t start = PFN_PHYS(start_pfn);
	size_t size = PFN_PHYS(nr_pages);
	int ret;

	*moved = false;

	/* Before the running kernel gives the memory up, not after */
	ret = mk_instance_begin_memory_removal(instance, start, size);
	if (ret)
		return ret;

	ret = mk_hotplug_request(instance, MK_RES_MEM_REMOVE, &payload,
				 sizeof(payload));
	if (ret < 0) {
		mk_instance_abort_memory_removal(instance, start, size);
		return ret;
	}

	mk_instance_unreach_memory(instance, start, size);
	mk_instance_finish_memory_removal(instance, start, size);
	*moved = true;
	return ret;
}

/**
 * mk_send_mem_remove - Take a range of memory from an instance
 * @instance_id: Target instance ID
 * @start_pfn: Starting page frame number
 * @nr_pages: Number of pages
 * @moved: Set when the range is back with the pool on record
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_send_mem_remove(int instance_id, u64 start_pfn, u64 nr_pages,
		       bool *moved)
{
	struct mk_instance *instance;
	int ret;

	*moved = false;

	if (instance_id == mk_self->id)
		return mk_do_mem_remove(start_pfn, nr_pages, moved);

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state == MK_STATE_ACTIVE) {
		ret = mk_running_mem_remove(instance, start_pfn, nr_pages, moved);
	} else {
		ret = mk_instance_remove_memory_region(instance,
						       PFN_PHYS(start_pfn),
						       PFN_PHYS(nr_pages));
		*moved = !ret;
	}

	mk_instance_put(instance);
	return ret;
}

static int mk_self_device_add(u16 domain, u8 bus, u8 devfn,
			      const char *driver_override, u32 flags,
			      bool *moved)
{
	int ret;

	if (!mk_pool_empty())
		return mk_pool_device_remove(domain, bus, devfn, driver_override,
					     flags, moved);

	if (mk_parent()) {
		ret = mk_pcifront_adopt_function(domain, bus, devfn);
		if (ret)
			return ret;
	}

	return mk_do_device_add(domain, bus, devfn, driver_override, flags,
				moved);
}

static int mk_running_device_add(struct mk_instance *instance,
				 struct pci_dev *pdev,
				 const char *driver_override, u32 flags,
				 bool *moved)
{
	struct mk_device_resource_payload payload = {
		.domain = pci_domain_nr(pdev->bus),
		.bus = pdev->bus->number,
		.devfn = pdev->devfn,
		.flags = flags,
		/* It may not have the function in its tree, nor even its bus */
		.vendor = pdev->vendor,
		.device = pdev->device,
	};
	const char *label;
	int ret;

	*moved = false;

	if (mk_iommu_group_shared(pdev)) {
		pci_err(pdev, "shares an IOMMU group, which an instance has from its start or not at all\n");
		return -EOPNOTSUPP;
	}

	if (driver_override)
		strscpy(payload.driver_override, driver_override,
			sizeof(payload.driver_override));
	mk_pci_bus_describe(pdev->bus, &payload.bus_desc);
	if (!device_property_read_string(&pdev->dev, "label", &label))
		strscpy(payload.label, label, sizeof(payload.label));

	/* The instance probes the function as soon as it hears of it */
	ret = mk_lease_grant(instance, pdev);
	if (ret) {
		pci_err(pdev, "not lent to instance %d: %d\n", instance->id, ret);
		return ret;
	}

	ret = mk_hotplug_request(instance, MK_RES_DEVICE_ADD, &payload,
				 sizeof(payload));
	if (ret < 0) {
		mk_lease_fence(instance, pdev);
		return ret;
	}
	*moved = true;

	ret = mk_pci_move_one(&mk_pool, &instance->res, payload.domain,
			      payload.bus, payload.devfn);
	if (ret < 0)
		pci_warn(pdev, "added to instance %d but not tracked there: %d\n",
			 instance->id, ret);
	return 0;
}

/**
 * mk_send_device_add - Give a PCI device to an instance
 * @instance_id: Target instance ID
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @driver_override: Target driver name for binding (can be NULL)
 * @flags: Additional flags
 * @moved: Set when the device is lent to the instance
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_send_device_add(int instance_id, u16 domain, u8 bus, u8 devfn,
		       const char *driver_override, u32 flags, bool *moved)
{
	struct mk_instance *instance;
	struct pci_dev *pdev;
	int ret;

	*moved = false;

	if (instance_id == mk_self->id)
		return mk_self_device_add(domain, bus, devfn, driver_override,
					  flags, moved);

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state != MK_STATE_ACTIVE) {
		ret = mk_pci_move_one(&mk_pool, &instance->res, domain, bus, devfn);
		*moved = !ret;
		goto out;
	}

	/* Not one kept with an instance that may still be running */
	if (!mk_pci_held(&mk_pool, domain, bus, devfn)) {
		pr_err("Device %04x:%02x:%02x.%x is not free in the pool\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		ret = -EBUSY;
		goto out;
	}

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (!pdev) {
		ret = -ENODEV;
		goto out;
	}

	ret = mk_running_device_add(instance, pdev, driver_override, flags, moved);
	pci_dev_put(pdev);
out:
	mk_instance_put(instance);
	return ret;
}

static int mk_running_device_remove(struct mk_instance *instance, u16 domain,
				    u8 bus, u8 devfn, bool *moved)
{
	struct mk_device_resource_payload payload = {
		.domain = domain,
		.bus = bus,
		.devfn = devfn,
	};
	struct pci_dev *pdev;
	int ret;

	*moved = false;

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);

	/* Fencing it would block the rest of its IOMMU group under the instance */
	if (pdev && mk_iommu_group_shared(pdev)) {
		pci_err(pdev, "shares an IOMMU group, which stays with instance %d until it stops\n",
			instance->id);
		ret = -EOPNOTSUPP;
		goto out;
	}

	ret = mk_hotplug_request(instance, MK_RES_DEVICE_REMOVE, &payload,
				 sizeof(payload));
	if (ret < 0)
		goto out;

	if (pdev)
		mk_lease_fence(instance, pdev);
	*moved = true;

	ret = mk_pci_move_one(&instance->res, &mk_pool, domain, bus,
			      devfn);
	if (ret < 0)
		pr_warn("Device %04x:%02x:%02x.%x removed from instance %d but still tracked there: %d\n",
			domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn),
			instance->id, ret);
	ret = 0;
out:
	pci_dev_put(pdev);
	return ret;
}

/**
 * mk_send_device_remove - Take a PCI device from an instance
 * @instance_id: Target instance ID
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @moved: Set when the device is no longer lent to the instance
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_send_device_remove(int instance_id, u16 domain, u8 bus, u8 devfn,
			  bool *moved)
{
	struct mk_instance *instance;
	int ret;

	*moved = false;

	if (instance_id == mk_self->id) {
		if (!mk_pool_empty())
			return mk_pool_device_add(domain, bus, devfn, NULL,
						  moved);
		return mk_do_device_remove(domain, bus, devfn, moved);
	}

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state == MK_STATE_ACTIVE) {
		ret = mk_running_device_remove(instance, domain, bus, devfn,
					       moved);
	} else {
		ret = mk_pci_move_one(&instance->res, &mk_pool,
				      domain, bus, devfn);
		*moved = !ret;
	}

	mk_instance_put(instance);
	return ret;
}
