// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * Multikernel device tree support: reading the resources of an instance
 * from a tree, and writing the tree of an instance from its record.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/kernel.h>
#include <linux/of.h>
#include <linux/of_fdt.h>
#include <linux/libfdt.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/ioport.h>
#include <linux/sizes.h>
#include <linux/pci.h>
#include <linux/cpumask.h>
#include <linux/memory_hotplug.h>
#include <uapi/linux/multikernel_virtio.h>
#include <linux/numa.h>
#include <linux/multikernel.h>

#include "internal.h"

void mk_dt_config_init(struct mk_dt_config *config)
{
	memset(config, 0, sizeof(*config));
	config->numa_node = NUMA_NO_NODE;
	INIT_LIST_HEAD(&config->pci_devices);
	INIT_LIST_HEAD(&config->platform_devices);
	INIT_LIST_HEAD(&config->virtio_devices);

	config->cpus = mk_cpu_set_alloc();
	if (!config->cpus)
		pr_warn("No memory for a CPU set, CPU assignment disabled\n");
}

void mk_dt_config_free(struct mk_dt_config *config)
{
	struct mk_pci_device *pci_dev, *tmp_pci;
	struct mk_platform_device *plat_dev, *tmp_plat;
	struct mk_virtio_dev *vdev, *tmp_vdev;

	list_for_each_entry_safe(vdev, tmp_vdev, &config->virtio_devices, list) {
		list_del(&vdev->list);
		kfree(vdev);
	}
	list_for_each_entry_safe(pci_dev, tmp_pci, &config->pci_devices, list) {
		list_del(&pci_dev->list);
		kfree(pci_dev);
	}
	list_for_each_entry_safe(plat_dev, tmp_plat, &config->platform_devices, list) {
		list_del(&plat_dev->list);
		kfree(plat_dev);
	}

	mk_cpu_set_free(config->cpus);
	config->cpus = NULL;
}

static int mk_dt_parse_memory(const void *fdt, int node,
			      struct mk_dt_config *config)
{
	const fdt64_t *prop;
	u64 size;
	int len;

	prop = fdt_getprop(fdt, node, MK_DT_RESOURCE_MEMORY, &len);
	if (!prop)
		return 0;

	if (len != sizeof(*prop)) {
		pr_err("%s is %d bytes, not a 64-bit size\n",
		       MK_DT_RESOURCE_MEMORY, len);
		return -EINVAL;
	}

	size = fdt64_to_cpu(*prop);
	if (!size || !PAGE_ALIGNED(size)) {
		pr_err("%s of 0x%llx is not a number of pages\n",
		       MK_DT_RESOURCE_MEMORY, size);
		return -EINVAL;
	}

	config->memory_size = size;
	return 0;
}

static int mk_dt_parse_numa(const void *fdt, int node,
			    struct mk_dt_config *config)
{
	const fdt32_t *prop;
	u32 nid;
	int len;

	prop = fdt_getprop(fdt, node, MK_DT_RESOURCE_NUMA, &len);
	if (!prop)
		return 0;

	if (len < (int)sizeof(*prop) || len % sizeof(*prop)) {
		pr_err("%s is %d bytes, not a list of 32-bit node IDs\n",
		       MK_DT_RESOURCE_NUMA, len);
		return -EINVAL;
	}

	nid = fdt32_to_cpu(prop[0]);
	if (nid >= MAX_NUMNODES) {
		pr_err("NUMA node %u in %s is out of range\n", nid,
		       MK_DT_RESOURCE_NUMA);
		return -EINVAL;
	}

	config->numa_node = nid;
	return 0;
}

static int mk_dt_parse_cpus(const void *fdt, int node,
			    struct mk_dt_config *config)
{
	const fdt64_t *prop;
	int len, i, ret;

	if (!config->cpus)
		return 0;

	prop = fdt_getprop(fdt, node, MK_DT_RESOURCE_CPUS, &len);
	if (!prop)
		return 0;

	if (!len || len % sizeof(*prop)) {
		pr_err("%s is %d bytes, not a list of 64-bit physical CPU IDs\n",
		       MK_DT_RESOURCE_CPUS, len);
		return -EINVAL;
	}

	mk_cpu_set_clear(config->cpus);
	for (i = 0; i < len / sizeof(*prop); i++) {
		ret = mk_cpu_set_add(config->cpus, fdt64_to_cpu(prop[i]));
		if (ret)
			return ret;
	}
	return 0;
}

static int mk_dt_add_pci_device(const void *fdt, int node,
				struct mk_dt_config *config, u16 domain, u8 bus,
				u8 devfn)
{
	const fdt32_t *vendor, *device;
	struct mk_pci_device *pci_dev;
	int vendor_len, device_len;

	vendor = fdt_getprop(fdt, node, "vendor-id", &vendor_len);
	device = fdt_getprop(fdt, node, "device-id", &device_len);
	if (!vendor || vendor_len != sizeof(*vendor) ||
	    !device || device_len != sizeof(*device)) {
		pr_err("PCI device '%s' has no valid vendor-id and device-id\n",
		       fdt_get_name(fdt, node, NULL));
		return -EINVAL;
	}

	pci_dev = kzalloc_obj(*pci_dev, GFP_KERNEL);
	if (!pci_dev)
		return -ENOMEM;

	pci_dev->vendor = fdt32_to_cpu(*vendor);
	pci_dev->device = fdt32_to_cpu(*device);
	pci_dev->domain = domain;
	pci_dev->bus = bus;
	pci_dev->slot = PCI_SLOT(devfn);
	pci_dev->func = PCI_FUNC(devfn);

	list_add_tail(&pci_dev->list, &config->pci_devices);
	config->pci_device_count++;
	return 0;
}

int mk_dt_parse_pci_id(const void *fdt, int node, u16 *domain, u8 *bus,
		       u8 *devfn)
{
	unsigned int d, b, slot, func;
	const char *pci_id;
	int len;

	pci_id = fdt_getprop(fdt, node, "pci-id", &len);
	if (!pci_id || len <= 0 || pci_id[len - 1] != '\0') {
		pr_err("No valid pci-id property in '%s'\n",
		       fdt_get_name(fdt, node, NULL));
		return -EINVAL;
	}

	if (sscanf(pci_id, "%x:%x:%x.%x", &d, &b, &slot, &func) != 4) {
		pr_err("Invalid pci-id format: '%s' (expected domain:bus:slot.func)\n",
		       pci_id);
		return -EINVAL;
	}

	*domain = d;
	*bus = b;
	*devfn = PCI_DEVFN(slot, func);
	return 0;
}

static int mk_dt_parse_pci_device(const void *fdt, int node,
				  struct mk_dt_config *config)
{
	u16 domain;
	u8 bus, devfn;
	int ret;

	ret = mk_dt_parse_pci_id(fdt, node, &domain, &bus, &devfn);
	if (ret)
		return ret;

	return mk_dt_add_pci_device(fdt, node, config, domain, bus, devfn);
}

static int mk_dt_parse_pci_bus(const void *fdt, int node, u16 domain,
			       struct mk_dt_config *config)
{
	int child, len, ret;

	fdt_for_each_subnode(child, fdt, node) {
		const fdt32_t *reg = fdt_getprop(fdt, child, "reg", &len);
		u32 hi;

		if (!reg || len < (int)sizeof(*reg))
			continue;

		if (fdt_getprop(fdt, child, "vendor-id", NULL)) {
			hi = fdt32_to_cpu(reg[0]);
			ret = mk_dt_add_pci_device(fdt, child, config, domain,
						   hi >> 16, hi >> 8);
		} else {
			ret = mk_dt_parse_pci_bus(fdt, child, domain, config);
		}
		if (ret)
			return ret;
	}

	return 0;
}

static int mk_dt_parse_pci_tree(const void *fdt, struct mk_dt_config *config)
{
	int node, len, ret;

	fdt_for_each_subnode(node, fdt, 0) {
		const fdt32_t *prop;
		u32 domain = 0;

		if (fdt_node_check_compatible(fdt, node, MK_PCI_HOST_BRIDGE))
			continue;

		prop = fdt_getprop(fdt, node, "linux,pci-domain", &len);
		if (prop && len == sizeof(*prop))
			domain = fdt32_to_cpu(*prop);

		ret = mk_dt_parse_pci_bus(fdt, node, domain, config);
		if (ret)
			return ret;
	}

	return 0;
}

static int mk_dt_parse_platform_device(const void *fdt, int node,
				       struct mk_dt_config *config)
{
	struct mk_platform_device *plat_dev;
	const char *hid, *name;

	hid = fdt_getprop(fdt, node, "acpi-hid", NULL);
	name = fdt_getprop(fdt, node, "device-name", NULL);
	if (!hid && !name) {
		pr_err("Platform device '%s' has neither acpi-hid nor device-name\n",
		       fdt_get_name(fdt, node, NULL));
		return -EINVAL;
	}

	plat_dev = kzalloc_obj(*plat_dev, GFP_KERNEL);
	if (!plat_dev)
		return -ENOMEM;

	if (hid)
		strscpy(plat_dev->hid, hid);
	if (name)
		strscpy(plat_dev->name, name);

	list_add_tail(&plat_dev->list, &config->platform_devices);
	config->platform_device_count++;
	return 0;
}

static int mk_dt_parse_devices(const void *fdt, int resources_node,
			       struct mk_dt_config *config)
{
	int devices_node, node, ret;
	const char *type;

	if (fdt_getprop(fdt, resources_node, "device-names", NULL)) {
		pr_err("device-names is not supported; assign devices with device-add\n");
		return -EINVAL;
	}

	devices_node = fdt_subnode_offset(fdt, resources_node, "devices");
	if (devices_node < 0)
		return 0;

	fdt_for_each_subnode(node, fdt, devices_node) {
		type = fdt_getprop(fdt, node, "device-type", NULL);
		if (!type)
			continue;

		if (!strcmp(type, "pci"))
			ret = mk_dt_parse_pci_device(fdt, node, config);
		else if (!strcmp(type, "platform"))
			ret = mk_dt_parse_platform_device(fdt, node, config);
		else
			continue;
		if (ret)
			return ret;
	}

	return 0;
}

static int mk_dt_parse_virtio(const void *fdt, int resources_node,
			      struct mk_dt_config *config)
{
	int virtio_node, node;

	virtio_node = fdt_subnode_offset(fdt, resources_node, "virtio");
	if (virtio_node < 0)
		return 0;

	fdt_for_each_subnode(node, fdt, virtio_node) {
		const fdt32_t *id = fdt_getprop(fdt, node, "device-id", NULL);
		const fdt32_t *queues = fdt_getprop(fdt, node, "queues", NULL);
		const fdt32_t *size = fdt_getprop(fdt, node, "queue-size", NULL);
		struct mk_virtio_dev *vdev;

		if (!id || !queues)
			return -EINVAL;
		if (config->virtio_device_count == MK_VIRTIO_MAX_DEVICES)
			return -E2BIG;
		if (fdt32_to_cpu(*queues) == 0 ||
		    fdt32_to_cpu(*queues) > MK_VIRTIO_MAX_QUEUES)
			return -EINVAL;

		vdev = kzalloc_obj(*vdev, GFP_KERNEL);
		if (!vdev)
			return -ENOMEM;
		vdev->device_id = fdt32_to_cpu(*id);
		vdev->num_queues = fdt32_to_cpu(*queues);
		vdev->queue_size = size ? fdt32_to_cpu(*size) : 256;
		strscpy(vdev->name, fdt_get_name(fdt, node, NULL), sizeof(vdev->name));
		list_add_tail(&vdev->list, &config->virtio_devices);
		config->virtio_device_count++;
	}
	return 0;
}

static int mk_dt_parse_common(const void *fdt, int resources_node,
			      struct mk_dt_config *config)
{
	int ret;

	ret = mk_dt_parse_memory(fdt, resources_node, config);
	if (!ret)
		ret = mk_dt_parse_cpus(fdt, resources_node, config);
	if (!ret)
		ret = mk_dt_parse_numa(fdt, resources_node, config);
	if (!ret)
		ret = mk_dt_parse_devices(fdt, resources_node, config);
	return ret;
}

/**
 * mk_dt_parse() - Read this kernel's own resources from its boot tree
 * @fdt: The boot tree, whose root is the instance
 * @config: Output configuration structure, freed by the caller
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_dt_parse(const void *fdt, struct mk_dt_config *config)
{
	int resources_node, ret;

	resources_node = fdt_path_offset(fdt, "/resources");
	if (resources_node < 0) {
		pr_err("No resources node in the boot tree\n");
		return -ENOENT;
	}

	ret = mk_dt_parse_common(fdt, resources_node, config);
	if (!ret)
		ret = mk_dt_parse_pci_tree(fdt, config);
	return ret;
}

/**
 * mk_dt_parse_resources() - Read the resources asked for a new instance
 * @fdt: Device tree blob
 * @resources_node: Offset of the resources node
 * @config: Output configuration structure, freed by the caller
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_dt_parse_resources(const void *fdt, int resources_node,
			  struct mk_dt_config *config)
{
	int ret;

	ret = mk_dt_parse_common(fdt, resources_node, config);
	if (!ret)
		ret = mk_dt_parse_virtio(fdt, resources_node, config);
	return ret;
}

#define MK_DT_FDT_MIN_SIZE	SZ_4K
#define MK_DT_FDT_MAX_SIZE	MK_MANIFEST_SIZE

static int mk_dt_emit_cpu_prop(void *fdt, const char *name,
			       const struct mk_cpu_set *set)
{
	unsigned int idx, count = mk_cpu_set_count(set);
	mk_phys_cpu_t phys_cpu_id;
	fdt64_t *array;
	int ret;

	if (!count)
		return 0;

	array = kmalloc_array(count, sizeof(*array), GFP_KERNEL);
	if (!array)
		return -ENOMEM;

	mk_cpu_set_for_each(idx, phys_cpu_id, set)
		array[idx] = cpu_to_fdt64(phys_cpu_id);

	ret = fdt_property(fdt, name, array, count * sizeof(*array));
	kfree(array);
	return ret;
}

static int mk_dt_pool_members(struct mk_cpu_set *members)
{
	struct mk_instance *instance;
	int ret;

	/*
	 * The root device tree is only generated from kernfs reads, which
	 * hold no instance lock; instance creation generates a device tree
	 * for the new instance, never for the root. A move between the
	 * two copies below can still make this snapshot stale.
	 */
	guard(mutex)(&mk_instance_mutex);
	ret = mk_pool_cpus_snapshot(members);
	list_for_each_entry(instance, &mk_instance_list, list) {
		if (ret)
			break;
		if (instance != mk_self)
			ret = mk_cpu_set_add_all(members, instance->cpus);
	}
	return ret;
}

static int mk_dt_emit_pool_members(void *fdt)
{
	struct mk_cpu_set *members = mk_cpu_set_alloc();
	struct mk_cpu_set *unclaimed = mk_cpu_set_alloc();
	mk_phys_cpu_t phys_cpu_id;
	unsigned int i;
	int ret = -ENOMEM;

	if (!members || !unclaimed)
		goto out;

	ret = mk_dt_pool_members(members);
	mk_cpu_set_for_each(i, phys_cpu_id, members) {
		if (!ret && mk_arch_cpu_unclaimed(phys_cpu_id))
			ret = mk_cpu_set_add(unclaimed, phys_cpu_id);
	}
	if (!ret)
		ret = mk_dt_emit_cpu_prop(fdt, "cpus", members);
	if (!ret)
		ret = mk_dt_emit_cpu_prop(fdt, "cpus-unclaimed", unclaimed);
out:
	mk_cpu_set_free(unclaimed);
	mk_cpu_set_free(members);
	return ret;
}

static int mk_dt_emit_cpu_kinds(void *fdt)
{
	struct mk_cpu_set *cpus = mk_cpu_set_alloc();
	struct mk_cpu_set *kind_cpus = mk_cpu_set_alloc();
	unsigned int i, kind, nr_kinds = 1;
	mk_phys_cpu_t phys_cpu_id;
	char name[32];
	int cpu, ret = -ENOMEM;

	if (!cpus || !kind_cpus)
		goto out;

	ret = mk_dt_pool_members(cpus);
	for_each_possible_cpu(cpu) {
		if (!ret)
			ret = mk_cpu_set_add(cpus, arch_cpu_physical_id(cpu));
	}
	mk_cpu_set_for_each(i, phys_cpu_id, cpus)
		nr_kinds = max(nr_kinds, mk_arch_cpu_kind(phys_cpu_id) + 1);
	if (ret || nr_kinds == 1)
		goto out;

	ret = fdt_begin_node(fdt, "cpu-kinds");
	for (kind = 0; !ret && kind < nr_kinds; kind++) {
		mk_cpu_set_clear(kind_cpus);
		mk_cpu_set_for_each(i, phys_cpu_id, cpus) {
			if (!ret && mk_arch_cpu_kind(phys_cpu_id) == kind)
				ret = mk_cpu_set_add(kind_cpus, phys_cpu_id);
		}

		snprintf(name, sizeof(name), "kind@%u", kind);
		if (!ret)
			ret = fdt_begin_node(fdt, name);
		if (!ret)
			ret = fdt_property_u32(fdt, "reg", kind);
		if (!ret)
			ret = mk_dt_emit_cpu_prop(fdt, "cpus", kind_cpus);
		if (!ret)
			ret = fdt_end_node(fdt);
	}
	if (!ret)
		ret = fdt_end_node(fdt);
out:
	mk_cpu_set_free(kind_cpus);
	mk_cpu_set_free(cpus);
	return ret;
}

static int mk_dt_emit_pool_free_cpus(void *fdt)
{
	struct mk_cpu_set *free = mk_cpu_set_alloc();
	int ret;

	if (!free)
		return -ENOMEM;

	ret = mk_pool_cpus_snapshot(free) ?:
	      mk_dt_emit_cpu_prop(fdt, "cpus-available", free);
	mk_cpu_set_free(free);
	return ret;
}

static int mk_dt_emit_pool_chunk(struct mk_chunk *chunk, void *data)
{
	u64 base = chunk->res.start;
	u64 size = resource_size(&chunk->res);
	void *fdt = data;
	char name[32];
	fdt64_t reg[2];
	int ret;

	snprintf(name, sizeof(name), "memory@%llx", base);
	reg[0] = cpu_to_fdt64(base);
	reg[1] = cpu_to_fdt64(size);

	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = fdt_property_string(fdt, "device_type", "memory");
	if (!ret)
		ret = fdt_property(fdt, "reg", reg, sizeof(reg));
	if (!ret)
		ret = fdt_property_u32(fdt, "numa-node-id", chunk->node);
	if (!ret)
		ret = fdt_end_node(fdt);

	return ret;
}

static int mk_dt_emit_instance_memory(struct mk_instance *instance, void *fdt)
{
	struct mk_memory_region *region;
	u64 total_size = 0;
	int ret;

	if (list_empty(&instance->memory_regions))
		return 0;

	list_for_each_entry(region, &instance->memory_regions, list)
		total_size += resource_size(&region->res);

	region = list_first_entry(&instance->memory_regions,
				  struct mk_memory_region, list);
	ret = fdt_property_u64(fdt, "memory-base", region->res.start);
	if (ret)
		return ret;

	return fdt_property_u64(fdt, "memory-bytes", total_size);
}

static int mk_dt_emit_devices(const struct list_head *platform_devices,
			      void *fdt)
{
	struct mk_platform_device *plat_dev;
	int ret;

	if (list_empty(platform_devices))
		return 0;

	ret = fdt_begin_node(fdt, "devices");
	if (ret)
		return ret;

	list_for_each_entry(plat_dev, platform_devices, list) {
		ret = fdt_begin_node(fdt, plat_dev->name);
		if (!ret)
			ret = fdt_property_string(fdt, "device-type", "platform");
		if (!ret && plat_dev->name[0])
			ret = fdt_property_string(fdt, "device-name",
						  plat_dev->name);
		if (!ret && plat_dev->hid[0])
			ret = fdt_property_string(fdt, "acpi-hid", plat_dev->hid);
		if (!ret)
			ret = fdt_end_node(fdt);
		if (ret)
			return ret;
	}

	return fdt_end_node(fdt);
}

#ifdef CONFIG_PCI
/* phys.hi of a PCI unit address: bbbbbbbb dddddfff 00000000 */
static u32 mk_dt_pci_phys_hi(u8 bus, u8 devfn)
{
	return (u32)bus << 16 | (u32)devfn << 8;
}

static int mk_dt_pci_bus_name(char *buf, size_t size, u16 domain, u8 bus)
{
	return scnprintf(buf, size, "pci@%x,%x", domain, bus);
}

static int mk_dt_emit_pci_reg(void *fdt, u8 bus, u8 devfn)
{
	fdt32_t reg[5] = { cpu_to_fdt32(mk_dt_pci_phys_hi(bus, devfn)) };

	return fdt_property(fdt, "reg", reg, sizeof(reg));
}

static int mk_dt_emit_pci_devices(const struct list_head *pci_devices,
				  struct pci_bus *bus, void *fdt)
{
	struct mk_pci_device *dev;
	u16 domain = pci_domain_nr(bus);
	char name[16];
	int ret;

	list_for_each_entry(dev, pci_devices, list) {
		if (dev->domain != domain || dev->bus != bus->number)
			continue;

		snprintf(name, sizeof(name), "pci@%x,%x", dev->slot, dev->func);
		ret = fdt_begin_node(fdt, name);
		if (!ret)
			ret = mk_dt_emit_pci_reg(fdt, dev->bus,
						 PCI_DEVFN(dev->slot, dev->func));
		if (!ret)
			ret = fdt_property_u32(fdt, "vendor-id", dev->vendor);
		if (!ret)
			ret = fdt_property_u32(fdt, "device-id", dev->device);
		if (!ret && dev->label[0])
			ret = fdt_property_string(fdt, "label", dev->label);
		if (!ret)
			ret = fdt_end_node(fdt);
		if (ret)
			return ret;
	}

	return 0;
}

/* The reg, ranges and coherence of a bus node, from mk_pci_bus_describe() */
static int mk_dt_emit_bus_desc(void *fdt, const struct mk_pci_bus_desc *desc)
{
	int ret = 0;

	if (desc->ecam) {
		fdt32_t reg[4];

		reg[0] = cpu_to_fdt32(upper_32_bits(desc->ecam));
		reg[1] = cpu_to_fdt32(lower_32_bits(desc->ecam));
		reg[2] = cpu_to_fdt32(upper_32_bits(SZ_1M));
		reg[3] = cpu_to_fdt32(lower_32_bits(SZ_1M));
		ret = fdt_property(fdt, "reg", reg, sizeof(reg));
	}
	if (!ret && desc->nr_ranges)
		ret = fdt_property(fdt, "ranges", desc->ranges,
				   desc->nr_ranges * sizeof(fdt32_t));
	if (!ret && (desc->flags & MK_PCI_BUS_COHERENT))
		ret = fdt_property(fdt, "dma-coherent", NULL, 0);
	return ret;
}

static int mk_dt_emit_one_bus(const struct list_head *pci_devices,
			      struct pci_bus *bus, void *fdt)
{
	struct mk_pci_bus_desc *desc;
	fdt32_t bus_range[2];
	char name[16];
	int ret;

	mk_dt_pci_bus_name(name, sizeof(name), pci_domain_nr(bus), bus->number);

	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = fdt_property_string(fdt, "compatible", MK_PCI_HOST_BRIDGE);
	if (!ret)
		ret = fdt_property_string(fdt, "device_type", "pci");
	if (!ret)
		ret = fdt_property_u32(fdt, "#address-cells", 3);
	if (!ret)
		ret = fdt_property_u32(fdt, "#size-cells", 2);
	if (!ret)
		ret = fdt_property_u32(fdt, "linux,pci-domain",
				       pci_domain_nr(bus));
	if (ret)
		return ret;

	bus_range[0] = cpu_to_fdt32(bus->number);
	bus_range[1] = cpu_to_fdt32(bus->number);
	ret = fdt_property(fdt, "bus-range", bus_range, sizeof(bus_range));
	if (ret)
		return ret;

	desc = kmalloc_obj(*desc, GFP_KERNEL);
	if (!desc)
		return -FDT_ERR_NOSPACE;
	mk_pci_bus_describe(bus, desc);
	ret = mk_dt_emit_bus_desc(fdt, desc);
	kfree(desc);
	if (ret)
		return ret;

	ret = mk_dt_emit_pci_devices(pci_devices, bus, fdt);
	if (ret)
		return ret;

	return fdt_end_node(fdt);
}

/*
 * mk_dt_emit_host_bridges() - Describe the buses of an instance's devices
 *
 * A spawn kernel boots without ACPI, so nothing tells it where its PCI
 * devices are or which windows they decode; this kernel knows both
 * exactly. The instance sees each bus that holds a device of its own as
 * a root bus with only those devices on it, and nothing of the bridges
 * above: they are this kernel's. One node per bus:
 *
 *   pci@0,9 {
 *       compatible = "multikernel,pci-host-bridge";
 *       device_type = "pci";
 *       #address-cells = <3>;
 *       #size-cells = <2>;
 *       linux,pci-domain = <0>;
 *       bus-range = <0x9 0x9>;
 *       ranges = <flags pci.hi pci.lo cpu.hi cpu.lo size.hi size.lo ...>;
 *       pci@0,0 {				a device the instance owns
 *           reg = <phys.hi 0 0 0 0>;
 *           vendor-id = <0x1af4>;
 *           device-id = <0x1041>;
 *       };
 *   };
 *
 * This is the devicetree PCI bus binding, with a device under the bus
 * it sits on, so the tree can be handed to the OF core as is and
 * pci_set_of_node() will find each device by its unit address. Bus,
 * device and function numbers are the real ones.
 */
static int mk_dt_emit_host_bridges(const struct list_head *pci_devices,
				   void *fdt)
{
	struct pci_bus *buses[32];
	struct mk_pci_device *pci_dev;
	int nr = 0, i, ret;

	list_for_each_entry(pci_dev, pci_devices, list) {
		struct pci_bus *bus;

		bus = pci_find_bus(pci_dev->domain, pci_dev->bus);
		if (!bus) {
			pr_warn("No bus %04x:%02x, device %04x:%02x:%02x.%x not reachable in the instance\n",
				pci_dev->domain, pci_dev->bus, pci_dev->domain,
				pci_dev->bus, pci_dev->slot, pci_dev->func);
			continue;
		}

		for (i = 0; i < nr; i++)
			if (buses[i] == bus)
				break;
		if (i < nr)
			continue;
		if (nr == ARRAY_SIZE(buses)) {
			pr_warn("Devices on more than %zu buses, rest not described\n",
				ARRAY_SIZE(buses));
			break;
		}
		buses[nr++] = bus;
	}

	for (i = 0; i < nr; i++) {
		ret = mk_dt_emit_one_bus(pci_devices, buses[i], fdt);
		if (ret)
			return ret;
	}

	return 0;
}

static int mk_dt_emit_bus_tree(struct pci_bus *bus, void *fdt,
			       struct mk_pci_bus_desc *desc)
{
	struct pci_bus *child;
	char name[16];
	int ret;

	mk_dt_pci_bus_name(name, sizeof(name), pci_domain_nr(bus), bus->number);
	mk_pci_bus_describe(bus, desc);
	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = fdt_property_u32(fdt, "#address-cells", 3);
	if (!ret)
		ret = fdt_property_u32(fdt, "#size-cells", 2);
	if (!ret)
		ret = mk_dt_emit_bus_desc(fdt, desc);
	if (!ret)
		ret = fdt_end_node(fdt);

	list_for_each_entry(child, &bus->children, node) {
		if (ret)
			break;
		ret = mk_dt_emit_bus_tree(child, fdt, desc);
	}
	return ret;
}

/**
 * mk_dt_emit_pci_buses() - Describe every PCI bus of this kernel
 * @fdt: An open node to add the description under
 *
 * A backup that outlives this kernel takes functions it did not boot
 * with, on buses it has never seen, once nobody is left to describe
 * them. So each bus is described up front, with the reg and ranges its
 * node would carry in a boot tree, and no compatible: these are not
 * buses of the backup until it takes a function on one.
 *
 *   multikernel,pci-buses {
 *       #address-cells = <2>; #size-cells = <2>;
 *       pci@0,4 { #address-cells = <3>; #size-cells = <2>;
 *                 reg = <...>; ranges = <...>; };
 *   };
 *
 * Return: 0 or a libfdt error.
 */
int mk_dt_emit_pci_buses(void *fdt)
{
	struct mk_pci_bus_desc *desc;
	struct pci_bus *bus = NULL;
	int ret;

	desc = kmalloc_obj(*desc, GFP_KERNEL);
	if (!desc)
		return -FDT_ERR_NOSPACE;

	ret = fdt_begin_node(fdt, "multikernel,pci-buses");
	if (!ret)
		ret = fdt_property_u32(fdt, "#address-cells", 2);
	if (!ret)
		ret = fdt_property_u32(fdt, "#size-cells", 2);
	pci_lock_rescan_remove();
	while (!ret && (bus = pci_find_next_bus(bus)))
		ret = mk_dt_emit_bus_tree(bus, fdt, desc);
	pci_unlock_rescan_remove();
	if (!ret)
		ret = fdt_end_node(fdt);
	kfree(desc);
	return ret;
}
#else /* !CONFIG_PCI */
static int mk_dt_emit_host_bridges(const struct list_head *pci_devices,
				   void *fdt)
{
	return 0;
}
#endif

#ifdef CONFIG_OF
static int mk_dt_emit_of_node(void *fdt, struct device_node *np)
{
	struct device_node *child;
	struct property *pp;
	int ret;

	ret = fdt_begin_node(fdt, np->full_name);
	if (ret)
		return ret;

	for_each_property_of_node(np, pp) {
		if (!strcmp(pp->name, "name"))
			continue;
		ret = fdt_property(fdt, pp->name, pp->value, pp->length);
		if (ret)
			return ret;
	}

	for_each_child_of_node(np, child) {
		if (!mk_of_pci_node_free(child))
			continue;
		ret = mk_dt_emit_of_node(fdt, child);
		if (ret) {
			of_node_put(child);
			return ret;
		}
	}

	return fdt_end_node(fdt);
}

static int mk_dt_emit_own_devices(void *fdt)
{
	struct device_node *np;
	int ret;

	for_each_compatible_node(np, NULL, "multikernel,pci-host-bridge") {
		ret = mk_dt_emit_of_node(fdt, np);
		if (ret) {
			of_node_put(np);
			return ret;
		}
	}

	return 0;
}
#else
static int mk_dt_emit_own_devices(void *fdt)
{
	return 0;
}
#endif

static int mk_dt_emit_pool_devices(const struct list_head *pci_devices,
				   const struct list_head *platform_devices,
				   void *fdt)
{
	return mk_dt_emit_devices(platform_devices, fdt);
}

static int mk_dt_emit_pool_bridges(const struct list_head *pci_devices,
				   const struct list_head *platform_devices,
				   void *fdt)
{
	return mk_dt_emit_host_bridges(pci_devices, fdt);
}

/**
 * mk_dt_emit_tree() - Write one instance device tree into @fdt
 * @instance: Instance to describe
 * @fdt: Buffer to write the sequential-write FDT into
 * @size: Size of @fdt
 * @chosen: Writes the /chosen node's properties, or NULL for no /chosen
 * @data: Passed to @chosen
 *
 * The root device tree of a kernel that manages a pool describes the
 * pool itself: its CPU members, the free subset, and one standard
 * memory node per chunk. Sequential writes demand that every /resources
 * property precede its first child node. With @chosen, this is the tree
 * a spawn of @instance boots from, as a bootloader would hand it over.
 *
 * Return: 0 on success, a libfdt error (-FDT_ERR_NOSPACE for a buffer
 * that is too small) or a negative error code on failure.
 */
int mk_dt_emit_tree(struct mk_instance *instance, void *fdt, size_t size,
		    int (*chosen)(void *fdt, void *data), void *data)
{
	bool pool = instance == mk_self && mk_pool_active();
	int ret;

	ret = fdt_create(fdt, size);
	if (!ret)
		ret = fdt_finish_reservemap(fdt);
	if (!ret)
		ret = fdt_begin_node(fdt, "");
	if (!ret)
		ret = fdt_property_string(fdt, "compatible", MK_FDT_COMPATIBLE);
	if (!ret && instance->name[0])
		ret = fdt_property_string(fdt, "model", instance->name);
	if (!ret)
		ret = fdt_property_u32(fdt, "#address-cells", 2);
	if (!ret)
		ret = fdt_property_u32(fdt, "#size-cells", 2);
	if (!ret)
		ret = fdt_property_u32(fdt, "id", instance->id);
	/* The unit memory moves into or out of this kernel in */
	if (!ret && instance == mk_self)
		ret = fdt_property_u64(fdt, "memory-granule",
				       MHP_SUBSECTIONS_ALIGN);
	if (!ret)
		ret = fdt_begin_node(fdt, "resources");
	if (ret)
		return ret;

	if (pool) {
		ret = mk_dt_emit_pool_members(fdt);
		if (!ret)
			ret = mk_dt_emit_pool_free_cpus(fdt);
	} else {
		ret = mk_dt_emit_instance_memory(instance, fdt);
		if (!ret)
			ret = mk_dt_emit_cpu_prop(fdt, "cpus", instance->cpus);
	}
	if (ret)
		return ret;

	if (pool) {
		ret = mk_pool_for_each_chunk(mk_dt_emit_pool_chunk, fdt);
		if (ret)
			return ret;
	}

	if (pool)
		ret = mk_pool_read_devices(mk_dt_emit_pool_devices, fdt);
	else
		ret = mk_dt_emit_devices(&instance->platform_devices, fdt);
	if (!ret)
		ret = fdt_end_node(fdt);	/* /resources */
	if (!ret && pool)
		ret = mk_dt_emit_cpu_kinds(fdt);
	if (!ret) {
		if (instance == mk_self && mk_spawned()) {
			ret = mk_dt_emit_own_devices(fdt);
		} else {
			if (pool)
				ret = mk_pool_read_devices(mk_dt_emit_pool_bridges,
							   fdt);
			else
				ret = mk_dt_emit_host_bridges(&instance->pci_devices,
							      fdt);
			if (!ret)
				ret = mk_virtio_emit_nodes(instance, fdt);
		}
	}
	if (!ret && chosen) {
		ret = fdt_begin_node(fdt, "chosen");
		if (!ret)
			ret = chosen(fdt, data);
		if (!ret)
			ret = fdt_end_node(fdt);
	}
	if (!ret)
		ret = fdt_end_node(fdt);	/* root */
	if (!ret)
		ret = fdt_finish(fdt);

	return ret;
}

static int mk_dt_copy_node(const void *src, int node, void *fdt)
{
	int prop, sub, ret;

	fdt_for_each_property_offset(prop, src, node) {
		const char *name;
		const void *val;
		int len;

		val = fdt_getprop_by_offset(src, prop, &name, &len);
		if (!val)
			return -EINVAL;
		ret = fdt_property(fdt, name, val, len);
		if (ret)
			return ret;
	}
	fdt_for_each_subnode(sub, src, node) {
		ret = fdt_begin_node(fdt, fdt_get_name(src, sub, NULL));
		if (!ret)
			ret = mk_dt_copy_node(src, sub, fdt);
		if (!ret)
			ret = fdt_end_node(fdt);
		if (ret)
			return ret;
	}
	return 0;
}

static void *mk_dt_keep_node(const void *src, int node)
{
	size_t size = SZ_1K;
	void *fdt;
	int ret;

	for (;;) {
		fdt = kmalloc(size, GFP_KERNEL);
		if (!fdt)
			return ERR_PTR(-ENOMEM);
		ret = fdt_create(fdt, size);
		if (!ret)
			ret = fdt_finish_reservemap(fdt);
		if (!ret)
			ret = fdt_begin_node(fdt, "");
		if (!ret)
			ret = mk_dt_copy_node(src, node, fdt);
		if (!ret)
			ret = fdt_end_node(fdt);
		if (!ret)
			ret = fdt_finish(fdt);
		if (!ret)
			break;
		kfree(fdt);
		if (ret != -FDT_ERR_NOSPACE || size >= MK_HOST_TREE_MAX)
			return ERR_PTR(-EINVAL);
		size *= 2;
	}
	fdt_pack(fdt);
	return fdt;
}

static int mk_dt_store_host_tree(const void *src, int node,
				 struct mk_instance *instance)
{
	void *fdt = mk_dt_keep_node(src, node);

	if (IS_ERR(fdt))
		return PTR_ERR(fdt);
	kfree(instance->host_tree);
	instance->host_tree = fdt;
	instance->host_tree_len = fdt_totalsize(fdt);
	/* A backup that will take a core of us says so with this node. */
	instance->dumps_host = fdt_subnode_offset(fdt, 0, "vmcore") >= 0;
	return 0;
}

static int mk_dt_store_framebuffer(const void *src, int node,
				   struct mk_instance *instance)
{
	void *fdt;

	if (fdt_node_check_compatible(src, node, "simple-framebuffer"))
		return -EINVAL;
	fdt = mk_dt_keep_node(src, node);
	if (IS_ERR(fdt))
		return PTR_ERR(fdt);
	kfree(instance->framebuffer);
	instance->framebuffer = fdt;
	return 0;
}

/*
 * The boot handoff user space asked for: a chosen node holding an empty
 * multikernel,ipi-buffer property, a multikernel,host-tree subtree and a
 * simple-framebuffer framebuffer node, each optional, which the spawn
 * boots with under its own /chosen. The property asks for a message ring,
 * allocated here; the boot tree says where it is.
 */
int mk_dt_parse_chosen(const void *fdt, int chosen_node,
		       struct mk_instance *instance)
{
	int node, prop, ret;

	fdt_for_each_property_offset(prop, fdt, chosen_node) {
		const char *name;
		int len;

		fdt_getprop_by_offset(fdt, prop, &name, &len);
		if (!name || strcmp(name, MK_DT_IPI_BUFFER) || len) {
			pr_err("Instance '%s': unsupported chosen property '%s'; only an empty %s is accepted\n",
			       instance->name, name ? name : "?",
			       MK_DT_IPI_BUFFER);
			return -EINVAL;
		}
		ret = mk_instance_alloc_ring(instance);
		if (ret)
			return ret;
	}
	fdt_for_each_subnode(node, fdt, chosen_node) {
		const char *name = fdt_get_name(fdt, node, NULL);

		if (name && !strcmp(name, "multikernel,host-tree")) {
			ret = mk_dt_store_host_tree(fdt, node, instance);
			if (ret) {
				pr_err("Instance '%s': cannot keep multikernel,host-tree (limit %d bytes): %d\n",
				       instance->name, MK_HOST_TREE_MAX, ret);
				return ret;
			}
		} else if (name && !strcmp(name, "framebuffer")) {
			ret = mk_dt_store_framebuffer(fdt, node, instance);
			if (ret) {
				pr_err("Instance '%s': framebuffer is not a simple-framebuffer: %d\n",
				       instance->name, ret);
				return ret;
			}
		} else {
			pr_err("Instance '%s': unsupported chosen node '%s'\n",
			       instance->name, name ? name : "?");
			return -EINVAL;
		}
	}
	return 0;
}

static int mk_dt_emit_kept(void *fdt, const char *name, const void *tree)
{
	int ret;

	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = mk_dt_copy_node(tree, 0, fdt);
	if (!ret)
		ret = fdt_end_node(fdt);
	return ret;
}

/* The stored host tree, as the multikernel,host-tree node of an open /chosen. */
int mk_dt_emit_host_tree(void *fdt, const struct mk_instance *instance)
{
	return mk_dt_emit_kept(fdt, "multikernel,host-tree", instance->host_tree);
}

/* The stored framebuffer, if any, as the framebuffer node of an open /chosen. */
int mk_dt_emit_framebuffer(void *fdt, const struct mk_instance *instance)
{
	if (!instance->framebuffer)
		return 0;
	return mk_dt_emit_kept(fdt, "framebuffer", instance->framebuffer);
}

static int mk_dt_emit_requested_chosen(void *fdt, void *data)
{
	struct mk_instance *instance = data;
	int ret = 0;

	if (instance->ipi_phys)
		ret = fdt_property(fdt, MK_DT_IPI_BUFFER, NULL, 0);
	if (!ret && instance->host_tree)
		ret = mk_dt_emit_host_tree(fdt, instance);
	if (!ret)
		ret = mk_dt_emit_framebuffer(fdt, instance);
	return ret;
}

static int mk_dt_emit_instance(struct mk_instance *instance, void *fdt,
			       size_t size)
{
	/* A child reads back the chosen node it was created with */
	if (instance == mk_self)
		return mk_dt_emit_tree(instance, fdt, size, NULL, NULL);

	return mk_dt_emit_tree(instance, fdt, size,
			       mk_dt_emit_requested_chosen, instance);
}

/**
 * mk_dt_generate_instance_dtb() - Generate instance DTB from kernel data structures
 * @instance: Instance with transferred resources (CPUs, memory, devices)
 * @out_dtb: Output pointer for generated DTB (caller must kfree)
 * @out_size: Output size of generated DTB
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_dt_generate_instance_dtb(struct mk_instance *instance,
				 void **out_dtb, size_t *out_size)
{
	size_t fdt_size = MK_DT_FDT_MIN_SIZE;
	void *fdt;
	int ret;

	for (;;) {
		fdt = kmalloc(fdt_size, GFP_KERNEL);
		if (!fdt)
			return -ENOMEM;

		ret = mk_dt_emit_instance(instance, fdt, fdt_size);
		if (!ret)
			break;

		kfree(fdt);
		if (ret != -FDT_ERR_NOSPACE || fdt_size >= MK_DT_FDT_MAX_SIZE)
			return ret;
		fdt_size *= 2;
	}

	*out_dtb = fdt;
	*out_size = fdt_totalsize(fdt);
	return 0;
}
