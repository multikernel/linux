// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * Multikernel instance device trees
 *
 * Builds the instance device tree the host hands to a spawn kernel in the
 * manifest, and restores an instance from the manifest on the spawn side.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/multikernel.h>
#include <linux/io.h>
#include <linux/pci.h>
#include <linux/netdevice.h>
#include <linux/libfdt.h>
#include <linux/of.h>
#include <linux/of_fdt.h>
#include <linux/of_pci.h>
#include <linux/sizes.h>
#include "internal.h"

#define PROP_SUB_FDT "fdt"

/*
 * The self instance: the record describing this running kernel.
 *
 * Initialization (in mk_instance_restore_from_manifest at early_initcall):
 *   - For host kernels (no manifest): Created with id=0, name="/"
 *   - For spawn kernels: Restored from the manifest's instance DTB
 *
 * Overlay operations reach this kernel through an /instances/<name> fragment
 * naming it, or through an /resources fragment when it manages a pool.
 */
struct mk_instance *mk_self;
EXPORT_SYMBOL_GPL(mk_self);

/* This spawn's record of the kernel that spawned it, NULL in the host */
struct mk_instance *host_instance;
EXPORT_SYMBOL_GPL(host_instance);

static int __init mk_dt_instance_info(const void *fdt, int *instance_id,
				      const char **instance_name)
{
	const fdt32_t *id_prop;
	const char *name;

	name = fdt_getprop(fdt, 0, "model", NULL);
	if (!name) {
		pr_err("No 'model' property naming the instance in the DTB\n");
		return -EINVAL;
	}

	id_prop = fdt_getprop(fdt, 0, "id", NULL);
	if (!id_prop) {
		pr_err("No 'id' property found in instance '%s'\n", name);
		return -ENOENT;
	}

	*instance_id = fdt32_to_cpu(*id_prop);
	*instance_name = name;
	return 0;
}

static void __init mk_register_cpus_from(struct device_node *np,
					 const char *prop)
{
	int i, n = of_property_count_u64_elems(np, prop);

	for (i = 0; i < n; i++) {
		u64 phys_id;

		if (of_property_read_u64_index(np, prop, i, &phys_id))
			break;
		mk_arch_register_cpu(phys_id);
	}
}

static void __init mk_register_cpus_from_host_tree(void)
{
	struct device_node *np;

	np = of_get_child_by_name(of_chosen, "multikernel,host-tree");
	if (!np)
		return;
	mk_register_cpus_from(np, "cpus");
	of_node_put(np);
}

/*
 * Register CPUs from the boot tree during SMP config phase. Called from
 * multikernel_parse_smp_config(), after the tree has been unflattened
 * and before the topology is finalized.
 */
void __init mk_register_cpus_from_manifest(void)
{
	struct device_node *np;

	if (!mk_manifest_phys())
		return;

	np = of_find_node_by_path("/resources");
	if (np) {
		mk_register_cpus_from(np, "cpus");
		of_node_put(np);
	}

	/*
	 * Register every other CPU the host tree names so they can be
	 * hot-added later: the topology rejects post-boot APIC IDs it did
	 * not see during enumeration. They are registered present and
	 * pruned from the present mask in mk_restore_instance_cpus(), which
	 * keeps a logical CPU assigned to each and avoids the
	 * hot-pluggable-APIC checks.
	 */
	if (of_chosen)
		mk_register_cpus_from_host_tree();
}

static int __init mk_restore_instance_cpus(struct mk_dt_config *config)
{
	mk_phys_cpu_t phys_cpu_id;
	unsigned int i;
	cpumask_var_t new_present;

	if (mk_cpu_set_empty(config->cpus))
		return 0;

	if (!alloc_cpumask_var(&new_present, GFP_KERNEL))
		return -ENOMEM;

	cpumask_clear(new_present);
	mk_cpu_set_for_each(i, phys_cpu_id, config->cpus) {
		int logical_cpu = arch_cpu_from_physical_id(phys_cpu_id);

		if (logical_cpu >= 0)
			cpumask_set_cpu(logical_cpu, new_present);
		else
			pr_warn("Physical CPU %llu not found in topology\n",
				phys_cpu_id);
	}

	/* Restrict present mask to only CPUs assigned to this instance */
	cpumask_and(&__cpu_present_mask, &__cpu_present_mask, new_present);
	free_cpumask_var(new_present);

	return 0;
}

static int __init mk_instance_alloc_ipi(struct mk_instance *instance)
{
	size_t size = sizeof(struct mk_shared_data);

	/* There is no pool yet, and nothing outlives the kernel firmware booted */
	instance->ipi_data = alloc_pages_exact(size, GFP_KERNEL | __GFP_ZERO);
	if (!instance->ipi_data) {
		pr_err("Failed to allocate IPI buffer for instance %d\n",
		       instance->id);
		return -ENOMEM;
	}
	instance->ipi_phys = virt_to_phys(instance->ipi_data);
	instance->ipi_pages = PAGE_ALIGN(size) >> PAGE_SHIFT;
	return 0;
}

static void __init mk_instance_unmap_ipi(struct mk_instance *instance)
{
	if (!instance->ipi_data)
		return;

	memunmap(instance->ipi_data);
	instance->ipi_data = NULL;
	instance->ipi_phys = 0;
}

static int __init mk_copy_platform_devices(const struct mk_dt_config *config,
					   struct mk_instance *instance)
{
	struct mk_platform_device *src_dev, *dst_dev;

	if (!config->platform_devices_valid)
		return 0;

	list_for_each_entry(src_dev, &config->platform_devices, list) {
		dst_dev = kmemdup(src_dev, sizeof(*src_dev), GFP_KERNEL);
		if (!dst_dev)
			return -ENOMEM;

		list_add_tail(&dst_dev->list, &instance->platform_devices);
		instance->platform_device_count++;
	}

	instance->platform_devices_valid = instance->platform_device_count > 0;
	return 0;
}

static bool __init mk_chosen_ring(const char *what, phys_addr_t *phys,
				  u32 *pages)
{
	char name[48];
	u64 addr;

	if (!of_chosen)
		return false;

	snprintf(name, sizeof(name), "multikernel,%s-buffer", what);
	if (of_property_read_u64(of_chosen, name, &addr))
		return false;
	snprintf(name, sizeof(name), "multikernel,%s-pages", what);
	if (of_property_read_u32(of_chosen, name, pages))
		return false;

	*phys = addr;
	return *phys && *pages;
}

static int __init mk_instance_map_ipi(struct mk_instance *instance,
				      const char *what)
{
	phys_addr_t phys;
	size_t size;
	u32 pages;

	if (!mk_chosen_ring(what, &phys, &pages))
		return -ENOENT;

	size = (size_t)pages << PAGE_SHIFT;
	if (size < sizeof(struct mk_shared_data)) {
		pr_err("The %s buffer is too small: %zu < %zu\n", what, size,
		       sizeof(struct mk_shared_data));
		return -EINVAL;
	}

	instance->ipi_data = memremap(phys, size, MEMREMAP_WB);
	if (!instance->ipi_data) {
		pr_err("Failed to map the %s buffer at %pa (%u pages)\n", what,
		       &phys, pages);
		return -ENOMEM;
	}

	instance->ipi_phys = phys;
	instance->ipi_pages = pages;
	return 0;
}

static int __init mk_restore_host_instance(void)
{
	struct mk_instance *hi;
	int ret;

	hi = mk_instance_alloc(0, "host");
	if (!hi)
		return -ENOMEM;

	ret = mk_instance_map_ipi(hi, "host-ipi");
	if (ret)
		goto err_free;

	ret = mk_instance_publish(hi);
	if (ret) {
		mk_instance_unmap_ipi(hi);
		goto err_free;
	}
	mk_instance_set_state(hi, MK_STATE_ACTIVE);
	host_instance = hi;
	return 0;

err_free:
	mk_instance_free(hi);
	return ret;
}

static int __init mk_self_init_host(void)
{
	struct mk_instance *instance;
	int ret, cpu;

	instance = mk_instance_alloc(0, "");
	if (!instance)
		return -ENOMEM;

	for_each_online_cpu(cpu) {
		if (mk_cpu_set_add(instance->cpus, arch_cpu_physical_id(cpu)))
			pr_warn("Failed to add CPU %d to the self instance\n",
				cpu);
	}

	ret = mk_instance_alloc_ipi(instance);
	if (!ret)
		ret = mk_instance_publish(instance);
	if (ret) {
		mk_instance_free(instance);
		return ret;
	}

	mk_self = instance;
	return 0;
}

/* What the boot tree says this spawn has, made into its own record */
static struct mk_instance * __init mk_self_from_config(int id, const char *name,
						       struct mk_dt_config *config)
{
	struct mk_instance *instance;
	int ret;

	ret = mk_restore_instance_cpus(config);
	if (ret)
		return ERR_PTR(ret);

	instance = mk_instance_alloc(id, name);
	if (!instance)
		return ERR_PTR(-ENOMEM);

	if (config->cpus) {
		ret = mk_cpu_set_copy(instance->cpus, config->cpus);
		if (ret)
			goto err_free;
	}

	/* The tree is the record of this kernel's PCI devices; the list stays empty */
	instance->pci_devices_valid = true;

	ret = mk_copy_platform_devices(config, instance);
	if (ret)
		goto err_free;

	/* Without a ring of its own this kernel runs, and hears from nobody */
	ret = mk_instance_map_ipi(instance, "ipi");
	if (ret && ret != -ENOENT)
		goto err_free;

	ret = mk_instance_publish(instance);
	if (ret) {
		mk_instance_unmap_ipi(instance);
		goto err_free;
	}

	return instance;

err_free:
	mk_instance_free(instance);
	return ERR_PTR(ret);
}

/*
 * A spawn: the manifest is its boot device tree. The OF core keeps the
 * flattened copy it unflattened, so parse that one.
 */
static int __init mk_self_restore_spawn(void)
{
	const void *fdt = initial_boot_params;
	struct mk_instance *instance;
	struct mk_dt_config config;
	const char *name;
	int id, ret;

	if (!fdt || !of_have_populated_dt()) {
		pr_err("Boot device tree from the manifest was not unflattened\n");
		return -ENOENT;
	}

	ret = mk_dt_instance_info(fdt, &id, &name);
	if (ret)
		return ret;

	mk_dt_config_init(&config);
	ret = mk_dt_parse(fdt, fdt_totalsize(fdt), &config);
	if (ret) {
		pr_err("Failed to parse DTB from manifest: %d\n", ret);
		goto out;
	}

	instance = mk_self_from_config(id, name, &config);
	if (IS_ERR(instance)) {
		ret = PTR_ERR(instance);
		goto out;
	}
	mk_self = instance;

	ret = mk_restore_host_instance();
	if (ret)
		pr_warn("No host instance, nothing can be sent to the host: %d\n",
			ret);
	else if (mk_self->ipi_data && mk_ipi_request_irq(host_instance))
		pr_err("No interrupt for messages from the host, none will be taken\n");

	pr_info("Restored self instance %d ('%s') from the boot tree\n", id,
		name);
	ret = 0;
out:
	mk_dt_config_free(&config);
	return ret;
}

/**
 * mk_instance_restore_from_manifest() - Set up the record of this kernel
 *
 * A spawn restores it from the boot tree its host placed in the manifest;
 * a kernel without a manifest is the host and starts from what it booted
 * with.
 *
 * Returns: 0 on success, negative error code on failure
 */
int __init mk_instance_restore_from_manifest(void)
{
	if (!mk_manifest_phys())
		return mk_self_init_host();

	return mk_self_restore_spawn();
}

/* Run at early_initcall to enforce CPU restrictions before per-CPU allocations */
early_initcall(mk_instance_restore_from_manifest);

/**
 * mk_pci_should_probe - Whether a PCI slot is this kernel's to probe
 * @bus: PCI bus
 * @devfn: device/function number
 *
 * Called before any config space read of the slot. A spawn kernel owns
 * exactly the devices its device tree describes under the bus's node,
 * bridges on the way down included, and must not touch any other slot
 * on the fabric it shares. A host probes everything: what it gives away
 * leaves it by explicit hot-unplug.
 *
 * Returns: true if probing should proceed, false to skip entirely
 */
bool mk_pci_should_probe(struct pci_bus *bus, int devfn)
{
	struct device_node *np;
	bool available;

	if (!mk_manifest_phys())
		return true;

	if (!bus->dev.of_node)
		return false;

	np = of_pci_find_child_device(bus->dev.of_node, devfn);
	available = np && of_device_is_available(np);
	of_node_put(np);
	return available;
}
EXPORT_SYMBOL_GPL(mk_pci_should_probe);

/*
 * A netdev's label is its interface name, the one the device had in the
 * kernel that pooled it, found from the node its device is bound to, as
 * DSA names its ports. Rename it once it is registered through the same
 * path as a rename from userspace. netif_change_name() rejects a name
 * that is invalid or already in use, and the driver's name then stands.
 */
static int mk_netdev_label_event(struct notifier_block *nb,
				 unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	struct device *parent;
	const char *label;
	int ret;

	if (event != NETDEV_REGISTER)
		return NOTIFY_DONE;

	/* A virtio or USB netdev hangs off its bus device, not the function */
	for (parent = dev->dev.parent; parent; parent = parent->parent)
		if (parent->of_node)
			break;
	if (!parent)
		return NOTIFY_DONE;

	if (of_property_read_string(parent->of_node, "label", &label))
		return NOTIFY_DONE;

	ret = netif_change_name(dev, label);
	if (ret)
		netdev_warn(dev, "label %s not applied: %d\n", label, ret);

	return NOTIFY_DONE;
}

static struct notifier_block mk_netdev_label_nb = {
	.notifier_call = mk_netdev_label_event,
};

static int __init mk_netdev_label_init(void)
{
	return register_netdevice_notifier(&mk_netdev_label_nb);
}
/* Before device_initcall, where the drivers that register netdevs run */
subsys_initcall(mk_netdev_label_init);

/**
 * mk_platform_device_allowed - Whether a platform device is this kernel's
 * @name: Platform device name, or NULL
 * @hid: ACPI hardware id, or NULL
 *
 * A spawn kernel has the platform devices its device tree lists under
 * /resources/devices, each named by device-name or acpi-hid. A host
 * has them all.
 *
 * Returns: true if the device may be registered
 */
bool mk_platform_device_allowed(const char *name, const char *hid)
{
	struct device_node *devices, *np;
	bool allowed = false;

	if (!mk_manifest_phys())
		return true;

	devices = of_find_node_by_path("/resources/devices");
	if (!devices)
		return false;

	for_each_child_of_node(devices, np) {
		const char *want;

		if (of_property_match_string(np, "device-type", "platform") < 0)
			continue;
		if (hid && !of_property_read_string(np, "acpi-hid", &want) &&
		    !strcmp(want, hid))
			allowed = true;
		if (name && !of_property_read_string(np, "device-name", &want) &&
		    !strcmp(want, name))
			allowed = true;
		if (allowed) {
			of_node_put(np);
			break;
		}
	}

	of_node_put(devices);
	return allowed;
}
EXPORT_SYMBOL_GPL(mk_platform_device_allowed);
