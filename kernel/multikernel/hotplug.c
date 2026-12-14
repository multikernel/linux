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
#include "internal.h"

static const char mk_mem_resource_name[] = "System RAM (multikernel)";

/*
 * CPU Hotplug Operations
 */
/*
 * Ownership tracking for this kernel's own hotplug: mk_self->cpus
 * is the set of CPUs this kernel owns, in the host and in spawn kernels
 * alike. The assignable-pool bookkeeping (mk_pool) is not done here;
 * it belongs to the mk_send_cpu_* initiator paths of the kernel that
 * manages the pool.
 */
static void mk_account_cpu_online(mk_phys_cpu_t cpu_id)
{
	if (mk_self->cpus && mk_cpu_set_add(mk_self->cpus, cpu_id))
		pr_warn("Multikernel hotplug: Failed to track CPU %llu\n",
			cpu_id);
}

static void mk_account_cpu_offline(mk_phys_cpu_t cpu_id)
{
	mk_cpu_set_del(mk_self->cpus, cpu_id);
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

static int mk_do_cpu_add(mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags)
{
	int logical_cpu;
	int ret;

	pr_info("Multikernel hotplug: Adding CPU %llu (numa=%d, flags=0x%x)\n",
		cpu_id, (int)numa_node, flags);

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
			pr_err("Multikernel hotplug: CPU %llu is not in this kernel's pool\n",
			       cpu_id);
			return -ENODEV;
		}
		set_cpu_present(logical_cpu, true);
	}

	if (cpu_online(logical_cpu)) {
		pr_warn("Multikernel hotplug: CPU %d (phys %llu) already online\n",
			logical_cpu, cpu_id);
		mk_account_cpu_online(cpu_id);
		return 0;
	}

	if (!get_cpu_device(logical_cpu)) {
		struct cpu *c = &per_cpu(cpu_devices, logical_cpu);
		c->hotpluggable = true;
		ret = register_cpu(c, logical_cpu);
		if (ret) {
			pr_err("Multikernel hotplug: Failed to register CPU %d: %d\n",
			       logical_cpu, ret);
			return ret;
		}
	}

	ret = add_cpu(logical_cpu);
	if (ret < 0) {
		pr_err("Multikernel hotplug: Failed to add CPU %d (phys %llu): %d\n",
		       logical_cpu, cpu_id, ret);
		return ret;
	}

	mk_account_cpu_online(cpu_id);

	pr_info("Multikernel hotplug: Successfully added CPU %d (phys %llu)\n",
		logical_cpu, cpu_id);

	return 0;
}

static int mk_do_cpu_remove(mk_phys_cpu_t cpu_id)
{
	int logical_cpu;
	int ret;

	logical_cpu = mk_cpu_to_logical(cpu_id);
	if (logical_cpu < 0) {
		pr_err("Multikernel hotplug: Physical CPU %llu not found\n", cpu_id);
		return -ENODEV;
	}

	if (!cpu_online(logical_cpu)) {
		pr_warn("Multikernel hotplug: CPU %d (phys %llu) already offline\n",
			logical_cpu, cpu_id);
		mk_account_cpu_offline(cpu_id);
		return 0;
	}

	if (!arch_cpu_is_hotpluggable(logical_cpu)) {
		pr_err("Multikernel hotplug: CPU %llu cannot leave this kernel\n", cpu_id);
		return -EINVAL;
	}

	ret = depart_cpu(logical_cpu);
	if (ret < 0) {
		pr_err("Multikernel hotplug: Failed to remove CPU %d (phys %llu): %d\n",
		       logical_cpu, cpu_id, ret);
		return ret;
	}

	mk_account_cpu_offline(cpu_id);

	/*
	 * Clear CPU from present mask to prevent host kernel from trying
	 * to interact with it after spawn kernel takes over.
	 */
	set_cpu_present(logical_cpu, false);

	pr_info("Multikernel hotplug: Successfully removed CPU %d (phys %llu)\n",
		logical_cpu, cpu_id);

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
			pr_warn("Multikernel hotplug: NUMA node %u out of range, using node 0\n",
				numa_node);
		return 0;
	}

	if (!node_online(nid) && try_online_node(nid) < 0) {
		pr_warn("Multikernel hotplug: Failed to online node %d, using node 0\n",
			nid);
		return 0;
	}

	return nid;
}

static int mk_do_mem_add(u64 start_pfn, u64 nr_pages, u32 numa_node, u32 mem_type)
{
	struct mk_mem_piece piece[3];
	int ret, i, n;
	int nid, online_type;
	u64 phys_addr;
	u64 size;

	phys_addr = PFN_PHYS(start_pfn);
	size = PFN_PHYS(nr_pages);

	online_type = mem_type & MK_MEM_NORMAL ? MMOP_ONLINE_KERNEL : MMOP_ONLINE_MOVABLE;
	pr_info("Multikernel hotplug: Adding memory 0x%llx-0x%llx (%llu MB) numa=%d type=0x%x\n",
		phys_addr, phys_addr + size - 1, size >> 20,
		(int)numa_node, mem_type);

	if (!IS_ALIGNED(phys_addr | size, MHP_SUBSECTIONS_ALIGN)) {
		pr_err("Multikernel hotplug: Memory 0x%llx+0x%llx not aligned to 0x%lx\n",
		       phys_addr, size, MHP_SUBSECTIONS_ALIGN);
		return -EINVAL;
	}

	nid = mk_mem_node(numa_node);
	n = mk_mem_pieces(phys_addr, size, piece);
	for (i = 0; i < n; i++) {
		ret = mk_mem_piece_add(nid, &piece[i], online_type);
		if (ret < 0) {
			pr_err("Multikernel hotplug: Failed to add memory at 0x%llx: %d\n",
			       piece[i].start, ret);
			while (i--)
				mk_mem_piece_remove(&piece[i]);
			return ret;
		}
	}

	pr_info("Multikernel hotplug: Successfully added and onlined memory at 0x%llx\n",
		phys_addr);
	return 0;
}

static int mk_do_mem_remove(u64 start_pfn, u64 nr_pages)
{
	struct mk_mem_piece piece[3];
	struct page *page;
	int ret, i, n, nid, online_type;
	u64 phys_addr;
	u64 size;

	phys_addr = PFN_PHYS(start_pfn);
	size = PFN_PHYS(nr_pages);

	pr_info("Multikernel hotplug: Removing memory 0x%llx-0x%llx (%llu MB)\n",
		phys_addr, phys_addr + size - 1, size >> 20);

	if (!IS_ALIGNED(phys_addr | size, MHP_SUBSECTIONS_ALIGN)) {
		pr_err("Multikernel hotplug: Memory 0x%llx+0x%llx not aligned to 0x%lx\n",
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
			pr_err("Multikernel hotplug: Failed to remove memory at 0x%llx: %d\n",
			       piece[i].start, ret);
			while (i--)
				mk_mem_piece_add(nid, &piece[i], online_type);
			return ret;
		}
	}

	pr_info("Multikernel hotplug: Successfully removed memory at 0x%llx\n", phys_addr);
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
		pci_err(pdev, "Multikernel hotplug: Driver %s not found\n", name);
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
			    const char *driver_override, u32 flags)
{
	struct pci_dev *pdev;
	int ret;

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (!pdev) {
		pr_err("Multikernel hotplug: PCI device %04x:%02x:%02x.%x not found\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return -ENODEV;
	}

	ret = mk_lease_unbind(pdev);
	if (ret) {
		pci_err(pdev, "Multikernel hotplug: still in use by an instance: %d\n",
			ret);
		goto out;
	}

	if (driver_override && driver_override[0])
		ret = mk_device_bind_to(pdev, driver_override);
	else
		ret = mk_device_bind_default(pdev);
	if (ret)
		pci_err(pdev, "Multikernel hotplug: not bound in this kernel: %d\n",
			ret);
out:
	pci_dev_put(pdev);
	return ret;
}

static int mk_do_device_remove(u16 domain, u8 bus, u8 devfn)
{
	struct pci_dev *pdev;
	int ret = 0, held;

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (!pdev) {
		pr_err("Multikernel hotplug: PCI device %04x:%02x:%02x.%x not found\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return -ENODEV;
	}

	/* Never lent, so its driver stays */
	if (pci_is_bridge(pdev)) {
		pci_err(pdev, "Multikernel hotplug: a bridge stays with this kernel\n");
		ret = -EINVAL;
		goto out;
	}

	/* Already let go of: the stub's remove would end a lease under its instance */
	if (mk_lease_held(pdev))
		goto out;

	if (pdev->dev.driver)
		device_release_driver(&pdev->dev);

	/* Held, so that no driver of this kernel takes it back by itself */
	held = mk_lease_bind(pdev);
	if (held)
		pci_warn(pdev, "Multikernel hotplug: not held for instances: %d\n",
			 held);
out:
	pci_dev_put(pdev);
	return ret;
}
#else
static int mk_do_device_add(u16 domain, u8 bus, u8 devfn,
			    const char *driver_override, u32 flags)
{
	return -EOPNOTSUPP;
}

static int mk_do_device_remove(u16 domain, u8 bus, u8 devfn)
{
	return -EOPNOTSUPP;
}
#endif

/*
 * Requests from another kernel
 */

static u64 mk_pci_resource_id(u16 domain, u8 bus, u8 devfn)
{
	return ((u32)domain << 16) | (bus << 8) | devfn;
}

/* A request, carried from the interrupt it arrived in to a worker */
struct mk_hotplug_work {
	struct work_struct work;
	int sender_instance_id;
	u32 operation;
	u64 resource_id;
	union {
		struct mk_cpu_resource_payload cpu;
		struct mk_mem_resource_payload mem;
		struct mk_device_resource_payload dev;
	} req;
};

/* What the sender waits on, which it worked out the same way */
static u64 mk_hotplug_resource_id(const struct mk_hotplug_work *hp)
{
	const struct mk_device_resource_payload *dev = &hp->req.dev;

	switch (hp->operation) {
	case MK_RES_CPU_ADD:
	case MK_RES_CPU_REMOVE:
		return hp->req.cpu.cpu_id;
	case MK_RES_MEM_ADD:
	case MK_RES_MEM_REMOVE:
		return hp->req.mem.start_pfn;
	default:
		return mk_pci_resource_id(dev->domain, dev->bus, dev->devfn);
	}
}

static int mk_hotplug_device_add(struct mk_device_resource_payload *dev)
{
	int ret;

	/* The sender is another kernel: its strings end where this one says */
	dev->driver_override[sizeof(dev->driver_override) - 1] = '\0';
	dev->label[sizeof(dev->label) - 1] = '\0';

	if (mk_manifest_phys()) {
		ret = mk_pcifront_add_function(dev->domain, dev->bus, dev->devfn,
					       dev->vendor, dev->device,
					       dev->label, &dev->bus_desc);
		if (ret)
			return ret;
	}

	return mk_do_device_add(dev->domain, dev->bus, dev->devfn,
				dev->driver_override, dev->flags);
}

static int mk_hotplug_run(struct mk_hotplug_work *hp)
{
	struct mk_cpu_resource_payload *cpu = &hp->req.cpu;
	struct mk_mem_resource_payload *mem = &hp->req.mem;
	struct mk_device_resource_payload *dev = &hp->req.dev;

	switch (hp->operation) {
	case MK_RES_CPU_ADD:
		return mk_do_cpu_add(cpu->cpu_id, cpu->numa_node, cpu->flags);
	case MK_RES_CPU_REMOVE:
		return mk_do_cpu_remove(cpu->cpu_id);
	case MK_RES_MEM_ADD:
		return mk_do_mem_add(mem->start_pfn, mem->nr_pages,
				     mem->numa_node, mem->mem_type);
	case MK_RES_MEM_REMOVE:
		return mk_do_mem_remove(mem->start_pfn, mem->nr_pages);
	case MK_RES_DEVICE_ADD:
		return mk_hotplug_device_add(dev);
	case MK_RES_DEVICE_REMOVE:
		return mk_do_device_remove(dev->domain, dev->bus, dev->devfn);
	default:
		return -EINVAL;
	}
}

static void mk_hotplug_work_fn(struct work_struct *work)
{
	struct mk_hotplug_work *hp = container_of(work, struct mk_hotplug_work, work);
	struct mk_resource_ack ack = {
		.operation = hp->operation,
		.resource_id = hp->resource_id,
	};
	int ret;

	ack.result = mk_hotplug_run(hp);

	ret = mk_send_message(hp->sender_instance_id, MK_MSG_RESOURCE, MK_RES_ACK,
			      &ack, sizeof(ack));
	if (ret < 0)
		pr_warn("Multikernel hotplug: Failed to send ACK op=0x%x resource=%llu: %d\n",
			hp->operation, hp->resource_id, ret);

	kfree(hp);
}

/*
 * Called in the interrupt a request arrived in, where none of it can be
 * done: hand it to a worker, which answers it.
 */
static int mk_hotplug_queue(struct mk_instance *from, u32 operation,
			    void *payload, u32 payload_len)
{
	struct mk_cpu_resource_payload *cpu = payload;
	struct mk_mem_resource_payload *mem = payload;
	struct mk_device_resource_payload *dev = payload;
	struct mk_hotplug_work *hp;
	size_t size;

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

	hp = kmalloc_obj(*hp, GFP_ATOMIC);
	if (!hp)
		return -ENOMEM;

	INIT_WORK(&hp->work, mk_hotplug_work_fn);
	hp->sender_instance_id = from->id;
	hp->operation = operation;
	memcpy(&hp->req, payload, size);
	hp->resource_id = mk_hotplug_resource_id(hp);
	schedule_work(&hp->work);

	return 0;
}

static void mk_resource_msg_handler(struct mk_instance *from, u32 msg_type, u32 subtype,
				    void *payload, u32 payload_len, void *ctx)
{
	struct mk_resource_ack *ack = payload;
	int ret;

	if (msg_type != MK_MSG_RESOURCE)
		return;

	if (subtype != MK_RES_ACK) {
		ret = mk_hotplug_queue(from, subtype, payload, payload_len);
		if (ret < 0)
			pr_err("Multikernel hotplug: Request 0x%x of instance %d not taken: %d\n",
			       subtype, from->id, ret);
		return;
	}

	if (payload_len < sizeof(*ack)) {
		pr_warn("Multikernel hotplug: Invalid ACK payload size: %u\n", payload_len);
		return;
	}

	pr_info("Multikernel hotplug: ACK op=0x%x resource=%llu result=%d\n",
		ack->operation, ack->resource_id, (int)ack->result);
	mk_msg_pending_complete(MK_MSG_RESOURCE, ack->operation,
				ack->resource_id, ack->result);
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

	pr_info("Initializing multikernel hotplug subsystem\n");

	/* Register handler for resource management messages */
	ret = mk_register_msg_handler(MK_MSG_RESOURCE, mk_resource_msg_handler, NULL);
	if (ret < 0) {
		pr_err("Failed to register multikernel hotplug message handler: %d\n", ret);
		return ret;
	}

	pr_info("Multikernel hotplug subsystem initialized\n");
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
 *
 * Only meaningful in a kernel that manages a pool (mk_pool non-NULL).
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_pool_cpu_add(mk_phys_cpu_t cpu_id)
{
	int logical_cpu;
	int ret;

	/* Already there, and never this kernel's to give */
	if (mk_arch_cpu_unclaimed(cpu_id))
		return 0;

	/*
	 * An offline CPU never reaches the park loop, so the pool would
	 * record a CPU nothing can ever wake.
	 */
	logical_cpu = mk_cpu_to_logical(cpu_id);
	if (logical_cpu < 0 || !cpu_online(logical_cpu)) {
		pr_err("Multikernel hotplug: CPU %llu must be online to join the pool\n",
		       cpu_id);
		return -EINVAL;
	}

	/*
	 * The pool set is the record of which CPUs are parked, so the add
	 * below must not be able to fail: grow it while the CPU is still
	 * ours to keep.
	 */
	ret = mk_cpu_set_reserve(mk_pool->cpus, 1);
	if (ret)
		return ret;

	ret = mk_do_cpu_remove(cpu_id);
	if (ret)
		return ret;

	/* The CPU parked in the pool park area and is assignable again */
	mk_cpu_set_add(mk_pool->cpus, cpu_id);

	return 0;
}

/**
 * mk_pool_cpu_remove - Take a free pool CPU back into this kernel
 * @cpu_id: Physical CPU ID
 * @numa_node: NUMA node to online the CPU on
 * @flags: Additional flags
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_pool_cpu_remove(mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags)
{
	int ret;

	if (!mk_cpu_set_contains(mk_pool->cpus, cpu_id)) {
		pr_err("Multikernel hotplug: CPU %llu is not free in the pool\n",
		       cpu_id);
		return -EBUSY;
	}

	if (mk_arch_cpu_unclaimed(cpu_id)) {
		pr_err("Multikernel hotplug: CPU %llu is not one this kernel can run on\n",
		       cpu_id);
		return -EINVAL;
	}

	ret = mk_do_cpu_add(cpu_id, numa_node, flags);
	if (ret)
		return ret;

	/* From here on it is an ordinary CPU of this kernel */
	mk_cpu_set_del(mk_pool->cpus, cpu_id);

	return 0;
}

/**
 * mk_pool_device_add - Move a PCI device of this kernel into its pool
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @label: Name the device had in this kernel, NULL for none
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_pool_device_add(u16 domain, u8 bus, u8 devfn, const char *label)
{
	struct pci_dev *pdev;
	bool held;
	int ret;

	/* Already free in the pool */
	if (mk_root_has_pci_device(domain, bus, devfn))
		return 0;

	/* Lent, or kept with nobody: not this kernel's to give */
	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	held = pdev && mk_lease_held(pdev);
	pci_dev_put(pdev);
	if (held) {
		pr_err("Multikernel hotplug: %04x:%02x:%02x.%x is not this kernel's to give\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return -EBUSY;
	}

	ret = mk_do_device_remove(domain, bus, devfn);
	if (ret)
		return ret;

	ret = mk_root_add_pci_device(domain, bus, devfn, label);
	if (ret && ret != -EEXIST) {
		/* Untracked, the device would belong to neither side */
		pr_err("Multikernel hotplug: device %04x:%02x:%02x.%x not tracked in pool: %d\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn), ret);
		if (mk_do_device_add(domain, bus, devfn, NULL, 0))
			pr_err("Multikernel hotplug: device %04x:%02x:%02x.%x could not be rebound to this kernel\n",
			       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return ret;
	}

	return 0;
}

/**
 * mk_pool_device_remove - Take a free pool PCI device back into this kernel
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @driver_override: Target driver name for binding (can be NULL)
 * @flags: Additional flags
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_pool_device_remove(u16 domain, u8 bus, u8 devfn,
			  const char *driver_override, u32 flags)
{
	int ret;

	if (!mk_root_has_pci_device(domain, bus, devfn)) {
		pr_err("Multikernel hotplug: device %04x:%02x:%02x.%x is not free in the pool\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return -EBUSY;
	}

	ret = mk_do_device_add(domain, bus, devfn, driver_override, flags);
	if (ret)
		return ret;

	ret = mk_root_del_pci_device(domain, bus, devfn);
	if (ret)
		pr_warn("Multikernel hotplug: device %04x:%02x:%02x.%x not dropped from pool: %d\n",
			domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn), ret);

	return 0;
}

/*
 * Moves between this kernel, or the pool it manages, and an instance. An
 * instance that is not running is only told apart from one that is by
 * what has to happen: its record changes, and nobody is asked.
 */

#define MK_HOTPLUG_TIMEOUT_MS	10000

/* Ask a running instance and wait for its answer */
static int mk_hotplug_request(struct mk_instance *instance, u32 operation,
			      u64 resource_id, void *payload, u32 payload_len)
{
	struct mk_pending_msg *pending;
	int ret;

	pending = mk_msg_pending_add(MK_MSG_RESOURCE, operation, resource_id);
	if (!pending)
		return -ENOMEM;

	ret = mk_send_message(instance->id, MK_MSG_RESOURCE, operation, payload,
			      payload_len);
	if (ret < 0) {
		/* Nothing was sent, so only the pending entry goes */
		mk_msg_pending_wait(pending, 0);
		return ret;
	}

	return mk_msg_pending_wait(pending, MK_HOTPLUG_TIMEOUT_MS);
}

static int mk_stopped_cpu_remove(struct mk_instance *instance,
				 mk_phys_cpu_t cpu_id)
{
	struct mk_cpu_set cpus = { .nr = 1, .cap = 1, .ids = &cpu_id };
	int ret;

	/*
	 * A CPU the instance has already run on is parked on that
	 * instance's context. Bring it back to the host slot before
	 * handing it to the pool, or a later spawn would try to wake
	 * it through a context it no longer watches. No-op for a CPU
	 * that never left the host slot; on failure the CPU stays
	 * with the instance rather than entering the pool unreachable.
	 */
	ret = mk_repark_cpu_to_host(instance, cpu_id);
	if (ret < 0) {
		pr_err("Multikernel hotplug: CPU %llu not reparked to host: %d\n",
		       cpu_id, ret);
		return ret;
	}

	return mk_instance_return_cpus(instance, &cpus);
}

static int mk_running_cpu_remove(struct mk_instance *instance,
				 mk_phys_cpu_t cpu_id)
{
	struct mk_cpu_resource_payload payload = {
		.cpu_id = cpu_id,
		.sender_instance_id = mk_self->id,
	};
	int ret;

	if (!mk_pool)
		return -ENODEV;

	/* The pool set must be able to take the CPU once it parks */
	ret = mk_cpu_set_reserve(mk_pool->cpus, 1);
	if (ret)
		return ret;

	ret = mk_hotplug_request(instance, MK_RES_CPU_REMOVE, cpu_id, &payload,
				 sizeof(payload));
	if (ret < 0)
		return ret;

	/*
	 * The spawn kernel parked the CPU on its own context when it went
	 * offline. Bring it back to the host slot so it can be spawned or
	 * hot-added elsewhere. If the CPU never claims the repark it still
	 * watches the instance's context, so it must stay accounted to the
	 * instance; released to the pool, a later spawn would target a CPU
	 * that cannot hear the host slot.
	 */
	ret = mk_repark_cpu_to_host(instance, cpu_id);
	if (ret < 0) {
		pr_err("Multikernel hotplug: CPU %llu offline in instance %d but not reparked to host: %d\n",
		       cpu_id, instance->id, ret);
		return ret;
	}

	mk_instance_forbid_cpu_msi(instance, cpu_id);
	mk_cpu_set_del(instance->cpus, cpu_id);
	mk_cpu_set_add(mk_pool->cpus, cpu_id);
	return 0;
}

/**
 * mk_send_cpu_remove - Take a CPU from an instance
 * @instance_id: Target instance ID
 * @cpu_id: Physical CPU ID to remove
 *
 * Returns: 0 on success, negative error code on failure or timeout
 */
int mk_send_cpu_remove(int instance_id, mk_phys_cpu_t cpu_id)
{
	struct mk_instance *instance;
	int ret;

	if (instance_id == mk_self->id)
		return mk_pool ? mk_pool_cpu_add(cpu_id) : mk_do_cpu_remove(cpu_id);

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state == MK_STATE_ACTIVE)
		ret = mk_running_cpu_remove(instance, cpu_id);
	else
		ret = mk_stopped_cpu_remove(instance, cpu_id);

	mk_instance_put(instance);
	return ret;
}

static int mk_running_cpu_add(struct mk_instance *instance, mk_phys_cpu_t cpu_id,
			      u32 numa_node, u32 flags)
{
	struct mk_cpu_resource_payload payload = {
		.cpu_id = cpu_id,
		.numa_node = numa_node,
		.flags = flags,
		.sender_instance_id = mk_self->id,
	};
	int ret;

	/*
	 * Only a CPU from the assignable pool is parked on the host slot;
	 * publishing a wakeup for any other CPU can only time out.
	 */
	if (!mk_cpu_set_contains(mk_pool->cpus, cpu_id)) {
		pr_err("Multikernel hotplug: CPU %llu is not in this kernel's pool\n",
		       cpu_id);
		return -EBUSY;
	}

	/* The instance's kernel has that CPU disabled, and cannot say why */
	if (!mk_cpu_set_empty(instance->cpus) &&
	    !mk_cpus_same_kind(cpu_id, mk_cpu_set_first(instance->cpus))) {
		pr_err("Multikernel hotplug: CPU %llu is not of the same kind as the CPUs of instance %d\n",
		       cpu_id, instance->id);
		return -EINVAL;
	}

	/* The instance may aim MSIs at the CPU as soon as it has it */
	ret = mk_instance_allow_cpu_msi(instance, cpu_id);
	if (ret)
		return ret;

	/*
	 * The CPU is parked on the host slot, where the spawn kernel's
	 * secondary wakeup cannot reach it. Point it at the instance's
	 * context before asking the instance to online it.
	 */
	ret = mk_repark_cpu_to_instance(instance, cpu_id);
	if (ret < 0) {
		pr_err("Multikernel hotplug: Failed to repark CPU %llu to instance %d: %d\n",
		       cpu_id, instance->id, ret);
		goto forbid;
	}

	ret = mk_hotplug_request(instance, MK_RES_CPU_ADD, cpu_id, &payload,
				 sizeof(payload));
	if (ret < 0) {
		/*
		 * Best effort: if the instance never picked the CPU up, it
		 * is still parked on the instance context and comes home;
		 * if the instance onlined it despite the error, nothing is
		 * watching the context and this times out harmlessly.
		 */
		mk_repark_cpu_to_host(instance, cpu_id);
		goto forbid;
	}

	if (mk_cpu_set_add(instance->cpus, cpu_id))
		pr_warn("Multikernel hotplug: Failed to track CPU %llu in instance %d\n",
			cpu_id, instance->id);
	mk_cpu_set_del(mk_pool->cpus, cpu_id);
	return 0;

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
 *
 * Returns: 0 on success, negative error code on failure or timeout
 */
int mk_send_cpu_add(int instance_id, mk_phys_cpu_t cpu_id, u32 numa_node, u32 flags)
{
	struct mk_cpu_set cpus = { .nr = 1, .cap = 1, .ids = &cpu_id };
	struct mk_instance *instance;
	int ret;

	if (instance_id == mk_self->id) {
		if (mk_pool)
			return mk_pool_cpu_remove(cpu_id, numa_node, flags);
		return mk_do_cpu_add(cpu_id, numa_node, flags);
	}

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state == MK_STATE_ACTIVE)
		ret = mk_running_cpu_add(instance, cpu_id, numa_node, flags);
	else
		ret = mk_instance_transfer_cpus(instance, &cpus);

	mk_instance_put(instance);
	return ret;
}

/* The range is already the instance's; on failure it is not any more */
static int mk_running_mem_add(struct mk_instance *instance,
			      struct mk_mem_resource_payload *payload)
{
	phys_addr_t start = PFN_PHYS(payload->start_pfn);
	size_t size = PFN_PHYS(payload->nr_pages);
	int ret;

	/* Its devices must reach the memory by the time the instance uses it */
	ret = mk_instance_map_devices(instance, start, size);
	if (ret < 0)
		goto remove;
	mk_virtio_user_memory_added(instance, start, size);

	ret = mk_hotplug_request(instance, MK_RES_MEM_ADD, payload->start_pfn,
				 payload, sizeof(*payload));
	/* Without an answer the kernel may still add it, so it stays its own */
	if (!ret || ret == -ETIMEDOUT)
		return ret;

	mk_instance_unmap_devices(instance, start, size);
	mk_virtio_user_memory_removing(instance, start, size);
remove:
	mk_instance_remove_memory_region(instance, start, size);
	return ret;
}

/**
 * mk_send_mem_add - Give a range of memory to an instance
 * @instance_id: Target instance ID
 * @start_pfn: Starting page frame number
 * @nr_pages: Number of pages
 * @numa_node: NUMA node ID
 * @mem_type: Memory type
 *
 * The range is taken from the pool for the instance first, so that it
 * must be free pool memory and no other instance can be given it; for an
 * instance that is not running, that is all.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_send_mem_add(int instance_id, u64 start_pfn, u64 nr_pages,
		    u32 numa_node, u32 mem_type)
{
	struct mk_mem_resource_payload payload = {
		.start_pfn = start_pfn,
		.nr_pages = nr_pages,
		.numa_node = numa_node,
		.mem_type = mem_type,
		.sender_instance_id = mk_self->id,
	};
	struct mk_instance *instance;
	int ret;

	if (instance_id == mk_self->id)
		return mk_do_mem_add(start_pfn, nr_pages, numa_node, mem_type);

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	/* Before the running kernel takes the memory on, not after */
	ret = mk_instance_add_memory_region(instance, PFN_PHYS(start_pfn),
					    PFN_PHYS(nr_pages));
	if (!ret && instance->state == MK_STATE_ACTIVE)
		ret = mk_running_mem_add(instance, &payload);

	mk_instance_put(instance);
	return ret;
}

static int mk_running_mem_remove(struct mk_instance *instance, u64 start_pfn,
				 u64 nr_pages)
{
	struct mk_mem_resource_payload payload = {
		.start_pfn = start_pfn,
		.nr_pages = nr_pages,
		.sender_instance_id = mk_self->id,
	};
	phys_addr_t start = PFN_PHYS(start_pfn);
	size_t size = PFN_PHYS(nr_pages);
	int ret;

	/* Before the running kernel gives the memory up, not after */
	ret = mk_instance_begin_memory_removal(instance, start, size);
	if (ret)
		return ret;

	ret = mk_hotplug_request(instance, MK_RES_MEM_REMOVE, start_pfn,
				 &payload, sizeof(payload));
	if (ret < 0) {
		mk_instance_abort_memory_removal(instance, start, size);
		return ret;
	}

	mk_instance_unmap_devices(instance, start, size);
	mk_virtio_user_memory_removing(instance, start, size);
	mk_instance_finish_memory_removal(instance, start, size);
	return ret;
}

/**
 * mk_send_mem_remove - Take a range of memory from an instance
 * @instance_id: Target instance ID
 * @start_pfn: Starting page frame number
 * @nr_pages: Number of pages
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_send_mem_remove(int instance_id, u64 start_pfn, u64 nr_pages)
{
	struct mk_instance *instance;
	int ret;

	if (instance_id == mk_self->id)
		return mk_do_mem_remove(start_pfn, nr_pages);

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state == MK_STATE_ACTIVE)
		ret = mk_running_mem_remove(instance, start_pfn, nr_pages);
	else
		ret = mk_instance_remove_memory_region(instance,
						       PFN_PHYS(start_pfn),
						       PFN_PHYS(nr_pages));

	mk_instance_put(instance);
	return ret;
}

static int mk_self_device_add(u16 domain, u8 bus, u8 devfn,
			      const char *driver_override, u32 flags)
{
	int ret;

	if (mk_pool)
		return mk_pool_device_remove(domain, bus, devfn, driver_override,
					     flags);

	if (mk_manifest_phys()) {
		ret = mk_pcifront_adopt_function(domain, bus, devfn);
		if (ret)
			return ret;
	}

	return mk_do_device_add(domain, bus, devfn, driver_override, flags);
}

static int mk_running_device_add(struct mk_instance *instance,
				 struct pci_dev *pdev,
				 const char *driver_override, u32 flags)
{
	struct mk_device_resource_payload payload = {
		.domain = pci_domain_nr(pdev->bus),
		.bus = pdev->bus->number,
		.devfn = pdev->devfn,
		.flags = flags,
		.sender_instance_id = mk_self->id,
		/* It may not have the function in its tree, nor even its bus */
		.vendor = pdev->vendor,
		.device = pdev->device,
	};
	int ret;

	if (mk_iommu_group_shared(pdev)) {
		pci_err(pdev, "shares an IOMMU group, which an instance has from its start or not at all\n");
		return -EOPNOTSUPP;
	}

	if (driver_override)
		strscpy(payload.driver_override, driver_override,
			sizeof(payload.driver_override));
	mk_pci_bus_describe(pdev->bus, &payload.bus_desc);
	mk_root_pci_label(payload.domain, payload.bus, payload.devfn,
			  payload.label, sizeof(payload.label));

	/* The instance probes the function as soon as it hears of it */
	ret = mk_lease_grant(instance, pdev);
	if (ret) {
		pci_err(pdev, "not lent to instance %d: %d\n", instance->id, ret);
		return ret;
	}

	ret = mk_hotplug_request(instance, MK_RES_DEVICE_ADD,
				 mk_pci_resource_id(payload.domain, payload.bus,
						    payload.devfn),
				 &payload, sizeof(payload));
	if (ret < 0) {
		mk_lease_fence(instance, pdev);
		return ret;
	}

	ret = mk_instance_add_pci_device(instance, payload.domain, payload.bus,
					 payload.devfn);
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
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_send_device_add(int instance_id, u16 domain, u8 bus, u8 devfn,
		       const char *driver_override, u32 flags)
{
	struct mk_instance *instance;
	struct pci_dev *pdev;
	int ret;

	if (instance_id == mk_self->id)
		return mk_self_device_add(domain, bus, devfn, driver_override,
					  flags);

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state != MK_STATE_ACTIVE) {
		ret = mk_instance_add_pci_device(instance, domain, bus, devfn);
		goto out;
	}

	/* Not one kept with an instance that may still be running */
	if (!mk_root_has_pci_device(domain, bus, devfn)) {
		pr_err("Multikernel hotplug: Device %04x:%02x:%02x.%x is not free in the pool\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		ret = -EBUSY;
		goto out;
	}

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (!pdev) {
		ret = -ENODEV;
		goto out;
	}

	ret = mk_running_device_add(instance, pdev, driver_override, flags);
	pci_dev_put(pdev);
out:
	mk_instance_put(instance);
	return ret;
}

static int mk_running_device_remove(struct mk_instance *instance, u16 domain,
				    u8 bus, u8 devfn)
{
	struct mk_device_resource_payload payload = {
		.domain = domain,
		.bus = bus,
		.devfn = devfn,
		.sender_instance_id = mk_self->id,
	};
	struct pci_dev *pdev;
	int ret;

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);

	/* Fencing it would block the rest of its IOMMU group under the instance */
	if (pdev && mk_iommu_group_shared(pdev)) {
		pci_err(pdev, "shares an IOMMU group, which stays with instance %d until it stops\n",
			instance->id);
		ret = -EOPNOTSUPP;
		goto out;
	}

	ret = mk_hotplug_request(instance, MK_RES_DEVICE_REMOVE,
				 mk_pci_resource_id(domain, bus, devfn),
				 &payload, sizeof(payload));
	if (ret < 0)
		goto out;

	if (pdev)
		mk_lease_fence(instance, pdev);

	ret = mk_instance_remove_pci_device(instance, domain, bus, devfn);
	if (ret < 0)
		pr_warn("Multikernel hotplug: Device %04x:%02x:%02x.%x removed from instance %d but still tracked there: %d\n",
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
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_send_device_remove(int instance_id, u16 domain, u8 bus, u8 devfn)
{
	struct mk_instance *instance;
	int ret;

	if (instance_id == mk_self->id) {
		if (mk_pool)
			return mk_pool_device_add(domain, bus, devfn, NULL);
		return mk_do_device_remove(domain, bus, devfn);
	}

	instance = mk_instance_find(instance_id);
	if (!instance)
		return -ENODEV;

	if (instance->state == MK_STATE_ACTIVE)
		ret = mk_running_device_remove(instance, domain, bus, devfn);
	else
		ret = mk_instance_remove_pci_device(instance, domain, bus, devfn);

	mk_instance_put(instance);
	return ret;
}
