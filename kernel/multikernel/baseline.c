// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * Multikernel baseline DTB validation and initialization
 *
 * The baseline device tree is a set of allocation requests: memory sizes
 * per NUMA node, physical CPU IDs, and devices this kernel hands to the
 * multikernel pool. It is applied exactly once, through the same move
 * primitives user space drives later through overlays.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/libfdt.h>
#include <linux/slab.h>
#include <linux/cpumask.h>
#include <linux/mm.h>
#include <linux/cpu.h>
#include <linux/numa.h>
#include <linux/multikernel.h>
#include <linux/ioport.h>
#include <linux/pci.h>

#include "internal.h"

#define MK_BASELINE_MAX_MEM_REQS MAX_NUMNODES

struct mk_baseline_mem_req {
	u64 base;		/* a range to claim when @claim, else unused */
	u64 size;
	int node;
	bool claim;
};

/* What a baseline asks for, parsed and checked before any of it is moved */
struct mk_baseline {
	struct mk_cpu_set *cpus;
	struct mk_baseline_mem_req *mem;
	int nr_mem;
	struct list_head pci_devices;
};

/*
 * The pool this kernel manages. The baseline creates it, so it exists
 * exactly in a kernel acting as a parent; it stays NULL until a
 * baseline is applied. instance->cpus, mk_self's included, always
 * means "CPUs that kernel instance owns"; the pool's set holds what
 * is owned by nobody and free to assign.
 */
struct mk_pool *mk_pool;

static int mk_baseline_parse_cpus(const void *fdt, int resources_node,
				  struct mk_cpu_set *requested)
{
	const fdt64_t *prop;
	int len, i, cpu_count;

	/* None is a pool of memory, and of the CPUs this kernel never booted */
	prop = fdt_getprop(fdt, resources_node, "cpus", &len);
	if (!prop)
		return 0;

	if (len % sizeof(fdt64_t) != 0) {
		pr_err("Invalid 'cpus' property length: %d (must be an array of 64-bit physical CPU IDs)\n",
		       len);
		return -EINVAL;
	}

	cpu_count = len / sizeof(fdt64_t);

	for (i = 0; i < cpu_count; i++) {
		mk_phys_cpu_t cpu_id = fdt64_to_cpu(prop[i]);
		int ret = mk_cpu_set_add(requested, cpu_id);

		if (ret)
			return ret;
	}

	return 0;
}

static int mk_baseline_parse_memory(const void *fdt, int resources_node,
				    struct mk_baseline_mem_req *reqs, int max)
{
	int node, n = 0, len;

	fdt_for_each_subnode(node, fdt, resources_node) {
		const char *name = fdt_get_name(fdt, node, NULL);
		const fdt64_t *size, *reg;
		const fdt32_t *nid;

		if (!name || strncmp(name, "memory@", 7))
			continue;

		if (n == max) {
			pr_err("Baseline: more than %d memory@ nodes\n", max);
			return -E2BIG;
		}

		reg = fdt_getprop(fdt, node, "reg", &len);
		reqs[n].claim = reg;
		if (reg) {
			if (len != 16) {
				pr_err("Baseline %s: 'reg' must be one <base size> pair of u64\n",
				       name);
				return -EINVAL;
			}
			reqs[n].base = fdt64_to_cpu(reg[0]);
			reqs[n].size = fdt64_to_cpu(reg[1]);
		} else {
			size = fdt_getprop(fdt, node, "size", &len);
			if (!size || len != 8) {
				pr_err("Baseline %s: needs 'size' or 'reg'\n", name);
				return -EINVAL;
			}
			reqs[n].size = fdt64_to_cpu(*size);
		}
		if (!reqs[n].size || !PAGE_ALIGNED(reqs[n].size)) {
			pr_err("Baseline %s: size 0x%llx not a positive page multiple\n",
			       name, reqs[n].size);
			return -EINVAL;
		}

		nid = fdt_getprop(fdt, node, "numa-node-id", &len);
		if (nid && len != 4) {
			pr_err("Baseline %s: invalid 'numa-node-id' length %d\n",
			       name, len);
			return -EINVAL;
		}

		reqs[n].node = nid ? (int)fdt32_to_cpu(*nid) : NUMA_NO_NODE;
		if (reqs[n].node != NUMA_NO_NODE &&
		    (reqs[n].node < 0 || reqs[n].node >= MAX_NUMNODES)) {
			pr_err("Baseline %s: numa-node-id %d out of range\n",
			       name, reqs[n].node);
			return -EINVAL;
		}

		n++;
	}

	if (!n) {
		if (fdt_getprop(fdt, resources_node, "memory-bytes", &len))
			pr_err("Baseline: memory-base/memory-bytes are no longer accepted; use memory@N { size; numa-node-id; }\n");
		else
			pr_err("Baseline has no memory@N node; the pool needs memory\n");
		return -EINVAL;
	}

	return n;
}

static void mk_baseline_free_pci_list(struct list_head *pci_list)
{
	struct mk_pci_device *pci_dev, *tmp;

	list_for_each_entry_safe(pci_dev, tmp, pci_list, list) {
		list_del(&pci_dev->list);
		kfree(pci_dev);
	}
}

/* What a baseline that failed part of the way may have left on this kernel */
static void mk_baseline_clear_resources(void)
{
	struct mk_platform_device *plat_dev, *plat_tmp;

	mk_instance_free_memory(mk_self);

	mk_baseline_free_pci_list(&mk_self->pci_devices);
	mk_self->pci_device_count = 0;
	mk_self->pci_devices_valid = false;

	list_for_each_entry_safe(plat_dev, plat_tmp, &mk_self->platform_devices, list) {
		list_del(&plat_dev->list);
		kfree(plat_dev);
	}
	mk_self->platform_device_count = 0;
	mk_self->platform_devices_valid = false;
}

/* CPUs this kernel gave up; the ones it never booted are always there */
static bool mk_baseline_pool_has_cpus(void)
{
	mk_phys_cpu_t cpu_id;
	unsigned int i;

	if (!mk_pool)
		return false;

	mk_cpu_set_for_each(i, cpu_id, mk_pool->cpus) {
		if (!mk_arch_cpu_unclaimed(cpu_id))
			return true;
	}
	return false;
}

static int mk_baseline_validate_cpus(const struct mk_cpu_set *requested)
{
	mk_phys_cpu_t phys_cpu_id;
	unsigned int i;
	int logical_cpu;

	mk_cpu_set_for_each(i, phys_cpu_id, requested) {
		logical_cpu = arch_cpu_from_physical_id(phys_cpu_id);
		if (logical_cpu < 0) {
			pr_err("Baseline CPU %llu not found in system (not present)\n",
			       phys_cpu_id);
			return -ENODEV;
		}

		if (!cpu_present(logical_cpu)) {
			pr_err("Baseline CPU %llu (logical %d) is not present\n",
			       phys_cpu_id, logical_cpu);
			return -ENODEV;
		}

		if (!arch_cpu_is_hotpluggable(logical_cpu)) {
			pr_err("Baseline CPU %llu cannot leave this kernel\n",
			       phys_cpu_id);
			return -EINVAL;
		}
	}

	return 0;
}

static int mk_baseline_parse_pci_device(const void *fdt, int dev_node,
					const char *dev_name,
					struct list_head *pci_list)
{
	const fdt32_t *vendor_prop, *device_prop;
	struct mk_pci_device *pci_dev;
	const char *label;
	u16 domain;
	u8 bus, devfn;
	int len, ret;

	ret = mk_dt_parse_pci_id(fdt, dev_node, &domain, &bus, &devfn);
	if (ret)
		return ret;

	vendor_prop = fdt_getprop(fdt, dev_node, "vendor-id", &len);
	if (!vendor_prop || len != 4) {
		pr_err("PCI device '%s' missing or invalid vendor-id\n", dev_name);
		return -EINVAL;
	}

	device_prop = fdt_getprop(fdt, dev_node, "device-id", &len);
	if (!device_prop || len != 4) {
		pr_err("PCI device '%s' missing or invalid device-id\n", dev_name);
		return -EINVAL;
	}

	label = fdt_getprop(fdt, dev_node, "label", &len);
	if (label && strnlen(label, len) >= sizeof(pci_dev->label)) {
		pr_err("PCI device '%s' label is longer than %zu characters\n",
		       dev_name, sizeof(pci_dev->label) - 1);
		return -EINVAL;
	}

	pci_dev = kzalloc_obj(*pci_dev, GFP_KERNEL);
	if (!pci_dev)
		return -ENOMEM;

	if (label)
		strscpy(pci_dev->label, label, sizeof(pci_dev->label));
	pci_dev->vendor = (u16)fdt32_to_cpu(*vendor_prop);
	pci_dev->device = (u16)fdt32_to_cpu(*device_prop);
	pci_dev->domain = domain;
	pci_dev->bus = bus;
	pci_dev->slot = PCI_SLOT(devfn);
	pci_dev->func = PCI_FUNC(devfn);

	list_add_tail(&pci_dev->list, pci_list);
	return 0;
}

static int mk_baseline_parse_platform_device(const void *fdt, int dev_node,
					     const char *dev_name)
{
	struct mk_platform_device *plat_dev;
	const char *device_name;

	plat_dev = kzalloc_obj(*plat_dev, GFP_KERNEL);
	if (!plat_dev)
		return -ENOMEM;

	device_name = fdt_getprop(fdt, dev_node, "device-name", NULL);
	strscpy(plat_dev->name, device_name ?: dev_name, sizeof(plat_dev->name));

	list_add_tail(&plat_dev->list, &mk_self->platform_devices);
	mk_self->platform_device_count++;
	mk_self->platform_devices_valid = true;
	return 0;
}

static int mk_baseline_parse_devices(const void *fdt, int resources_node,
				     struct list_head *pci_list)
{
	int devices_node, dev_node, ret;

	devices_node = fdt_subnode_offset(fdt, resources_node, "devices");
	if (devices_node < 0)
		return 0;

	fdt_for_each_subnode(dev_node, fdt, devices_node) {
		const char *dev_name = fdt_get_name(fdt, dev_node, NULL);
		const char *device_type;

		device_type = fdt_getprop(fdt, dev_node, "device-type", NULL);
		if (!device_type) {
			pr_warn("Device '%s' has no device-type property, skipping\n",
				dev_name);
			continue;
		}

		if (!strcmp(device_type, "pci")) {
			ret = mk_baseline_parse_pci_device(fdt, dev_node, dev_name,
							   pci_list);
		} else if (!strcmp(device_type, "platform")) {
			ret = mk_baseline_parse_platform_device(fdt, dev_node,
								dev_name);
		} else {
			pr_warn("Unknown device-type '%s' for device '%s', skipping\n",
				device_type, dev_name);
			continue;
		}
		if (ret)
			return ret;
	}

	return 0;
}

static int mk_baseline_grow_pool(const struct mk_baseline_mem_req *reqs, int n)
{
	int i, ret;

	for (i = 0; i < n; i++) {
		if (reqs[i].claim)
			ret = mk_pool_mem_claim(reqs[i].base, reqs[i].size,
						reqs[i].node);
		else
			ret = mk_pool_mem_grow(reqs[i].size, reqs[i].node, NULL);
		if (ret) {
			pr_err("Baseline: failed to %s %llu MB on node %d: %d\n",
			       reqs[i].claim ? "claim" : "allocate",
			       reqs[i].size >> 20, reqs[i].node, ret);
			return ret;
		}
	}

	return 0;
}

static int mk_baseline_initialize_cpus(const struct mk_cpu_set *requested)
{
	mk_phys_cpu_t phys_cpu_id;
	unsigned int i;
	int ret, failed = 0;

	mk_cpu_set_for_each(i, phys_cpu_id, requested) {
		ret = mk_pool_cpu_add(phys_cpu_id);
		if (ret) {
			pr_err("Failed to move CPU %llu into the pool: %d\n",
			       phys_cpu_id, ret);
			failed++;
		}
	}

	return failed ? -EBUSY : 0;
}

/* In the pool's free set, or lent to an instance */
static bool mk_baseline_pool_holds(mk_phys_cpu_t cpu_id)
{
	struct mk_instance *instance;
	bool holds = mk_cpu_set_contains(mk_pool->cpus, cpu_id);

	mutex_lock(&mk_instance_mutex);
	list_for_each_entry(instance, &mk_instance_list, list) {
		if (instance != mk_self &&
		    mk_cpu_set_contains(instance->cpus, cpu_id))
			holds = true;
	}
	mutex_unlock(&mk_instance_mutex);
	return holds;
}

/*
 * Take the CPUs this kernel never booted into the pool. There is nothing
 * to offline: firmware has kept such a CPU idle since boot. One that does
 * not turn out idle is left out, and tried again with the next baseline.
 */
static void mk_baseline_discover_cpus(void)
{
	struct mk_cpu_set *found = mk_cpu_set_alloc();
	mk_phys_cpu_t cpu_id;
	unsigned int i;
	int ret;

	if (!found)
		return;

	ret = mk_arch_pool_discover(found);
	if (ret)
		pr_err("Baseline: looking for unclaimed CPUs failed: %d\n", ret);

	mk_cpu_set_for_each(i, cpu_id, found) {
		if (mk_baseline_pool_holds(cpu_id))
			continue;
		ret = mk_arch_confirm_parked(cpu_id) ?:
		      mk_cpu_set_add(mk_pool->cpus, cpu_id);
		if (ret)
			pr_err("Baseline: unclaimed CPU %llu stays out of the pool: %d\n",
			       cpu_id, ret);
	}
	mk_cpu_set_free(found);
}

/* A device that stays behind does not fail the baseline */
static void mk_baseline_initialize_devices(struct list_head *pci_list)
{
	struct mk_pci_device *pci_dev;
	int ret;

	list_for_each_entry(pci_dev, pci_list, list) {
		ret = mk_pool_device_add(pci_dev->domain, pci_dev->bus,
					 PCI_DEVFN(pci_dev->slot, pci_dev->func),
					 pci_dev->label);
		if (ret)
			pr_warn("PCI device %04x:%04x@%04x:%02x:%02x.%x not moved into the pool: %d\n",
				pci_dev->vendor, pci_dev->device, pci_dev->domain,
				pci_dev->bus, pci_dev->slot, pci_dev->func, ret);
	}
}

static int mk_baseline_alloc(struct mk_baseline *baseline)
{
	INIT_LIST_HEAD(&baseline->pci_devices);
	baseline->nr_mem = 0;
	baseline->mem = kcalloc(MK_BASELINE_MAX_MEM_REQS, sizeof(*baseline->mem),
				GFP_KERNEL);
	baseline->cpus = mk_cpu_set_alloc();
	if (baseline->mem && baseline->cpus)
		return 0;

	mk_cpu_set_free(baseline->cpus);
	kfree(baseline->mem);
	return -ENOMEM;
}

static void mk_baseline_free(struct mk_baseline *baseline)
{
	mk_baseline_free_pci_list(&baseline->pci_devices);
	mk_cpu_set_free(baseline->cpus);
	kfree(baseline->mem);
}

/* Nothing of this kernel moves until the whole request has been read */
static int mk_baseline_parse(const void *fdt, int resources_node,
			     struct mk_baseline *baseline)
{
	int ret;

	ret = mk_baseline_parse_cpus(fdt, resources_node, baseline->cpus);
	if (ret)
		return ret;

	ret = mk_baseline_parse_memory(fdt, resources_node, baseline->mem,
				       MK_BASELINE_MAX_MEM_REQS);
	if (ret < 0)
		return ret;
	baseline->nr_mem = ret;

	ret = mk_baseline_parse_devices(fdt, resources_node,
					&baseline->pci_devices);
	if (ret)
		return ret;

	return mk_baseline_validate_cpus(baseline->cpus);
}

/*
 * The move primitives only track a resource in the pool once the pool
 * exists, so it has to be there before the first move.
 */
static int mk_baseline_create_pool(void)
{
	struct mk_pool *pool;

	if (mk_pool)
		return 0;

	pool = kzalloc_obj(*pool, GFP_KERNEL);
	if (!pool)
		return -ENOMEM;

	pool->cpus = mk_cpu_set_alloc();
	if (!pool->cpus) {
		kfree(pool);
		return -ENOMEM;
	}
	INIT_LIST_HEAD(&pool->chunks);
	mutex_init(&pool->mem_lock);
	mk_pool = pool;
	return 0;
}

/* Memory first: the CPUs that join the pool park in it */
static int mk_baseline_fill_pool(struct mk_baseline *baseline)
{
	int ret;

	ret = mk_baseline_create_pool();
	if (ret)
		return ret;

	ret = mk_baseline_grow_pool(baseline->mem, baseline->nr_mem);
	if (ret)
		return ret;

	ret = mk_arch_pool_park_setup();
	if (ret) {
		pr_err("Baseline pool park setup failed: %d\n", ret);
		return ret;
	}

	ret = mk_baseline_initialize_cpus(baseline->cpus);
	if (ret)
		return ret;

	mk_baseline_discover_cpus();
	mk_baseline_initialize_devices(&baseline->pci_devices);
	return 0;
}

/* The caller has checked the header of @fdt against the size it was given */
int mk_baseline_apply(const void *fdt)
{
	struct mk_baseline baseline;
	int resources_node;
	int ret;

	if (!mk_self) {
		pr_err("mk_self not initialized\n");
		return -EINVAL;
	}

	if (!mk_pool_empty() || mk_baseline_pool_has_cpus() ||
	    mk_self->pci_device_count) {
		pr_err("Baseline already applied; change the pool with an overlay targeting /resources\n");
		return -EBUSY;
	}

	resources_node = fdt_path_offset(fdt, "/resources");
	if (resources_node < 0) {
		pr_err("No /resources node found in baseline DTB\n");
		return -EINVAL;
	}

	ret = mk_baseline_alloc(&baseline);
	if (ret)
		return ret;

	mk_baseline_clear_resources();

	ret = mk_baseline_parse(fdt, resources_node, &baseline);
	if (!ret)
		ret = mk_baseline_fill_pool(&baseline);

	mk_baseline_free(&baseline);
	return ret;
}
