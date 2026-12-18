// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * The record of this kernel, made at boot: a host starts it from what it
 * booted with, a spawn restores it and its host's from its boot tree.
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/multikernel.h>
#include <linux/io.h>
#include <linux/libfdt.h>
#include <linux/of.h>
#include <linux/of_fdt.h>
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

	if (mk_cpu_set_empty(&config->res.cpus))
		return 0;

	if (!alloc_cpumask_var(&new_present, GFP_KERNEL))
		return -ENOMEM;

	cpumask_clear(new_present);
	mk_cpu_set_for_each(i, phys_cpu_id, &config->res.cpus) {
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

static int __init mk_self_alloc_force_halt(struct mk_instance *instance)
{
	/* There is no pool yet, and nothing outlives the kernel firmware booted */
	instance->force_halt = alloc_pages_exact(PAGE_SIZE,
					   GFP_KERNEL | __GFP_ZERO);
	if (!instance->force_halt)
		return -ENOMEM;

	instance->force_halt_phys = virt_to_phys(instance->force_halt);
	return 0;
}

static int __init mk_copy_platform_devices(const struct mk_dt_config *config,
					   struct mk_instance *instance)
{
	struct mk_platform_device *src_dev, *dst_dev;

	list_for_each_entry(src_dev, &config->res.platform_devices, list) {
		dst_dev = kmemdup(src_dev, sizeof(*src_dev), GFP_KERNEL);
		if (!dst_dev)
			return -ENOMEM;
		list_add_tail(&dst_dev->list, &instance->res.platform_devices);
	}
	return 0;
}

static int __init mk_instance_map_force_halt(struct mk_instance *instance,
					     const char *prop)
{
	u64 phys;

	if (!of_chosen || of_property_read_u64(of_chosen, prop, &phys) || !phys)
		return -ENOENT;

	instance->force_halt = memremap(phys, PAGE_SIZE, MEMREMAP_WB);
	if (!instance->force_halt) {
		pr_err("Failed to map %s at %#llx\n", prop, phys);
		return -ENOMEM;
	}
	instance->force_halt_phys = phys;
	return 0;
}

static void __init mk_instance_unmap_force_halt(struct mk_instance *instance)
{
	if (!instance->force_halt)
		return;

	memunmap(instance->force_halt);
	instance->force_halt = NULL;
	instance->force_halt_phys = 0;
}

/* Without a channel this kernel runs, and hears from nobody */
static void __init mk_host_open_channel(struct mk_instance *host)
{
	struct mk_shared_data *shared;
	u64 phys;

	if (!of_chosen ||
	    of_property_read_u64(of_chosen, MK_DT_IPI_BUFFER, &phys) || !phys)
		return;

	shared = memremap(phys, sizeof(*shared), MEMREMAP_WB);
	if (!shared) {
		pr_err("Failed to map the channel at %#llx\n", phys);
		return;
	}
	mk_channel_to_parent(&host->chan, shared, phys);
}

static int __init mk_restore_host_instance(void)
{
	struct mk_instance *hi;
	int ret;

	hi = mk_instance_alloc(0, "host");
	if (!hi)
		return -ENOMEM;

	ret = mk_instance_map_force_halt(hi, MK_DT_HOST_FORCE_HALT);
	if (ret && ret != -ENOENT)
		goto err_free;

	ret = mk_instance_publish(hi);
	if (ret) {
		mk_instance_unmap_force_halt(hi);
		goto err_free;
	}
	mk_host_open_channel(hi);
	mk_instance_set_state(hi, MK_STATE_ACTIVE);
	mk_self->parent = hi;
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
		if (mk_cpu_set_add(&instance->res.cpus, arch_cpu_physical_id(cpu)))
			pr_warn("Failed to add CPU %d to the self instance\n",
				cpu);
	}

	ret = mk_self_alloc_force_halt(instance);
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
	u32 flags = 0;
	int ret;

	ret = mk_restore_instance_cpus(config);
	if (ret)
		return ERR_PTR(ret);

	instance = mk_instance_alloc(id, name);
	if (!instance)
		return ERR_PTR(-ENOMEM);

	of_property_read_u32(of_chosen, MK_DT_FLAGS, &flags);
	instance->may_fence = flags & MK_BOOT_MAY_FENCE;

	ret = mk_cpu_set_copy(&instance->res.cpus, &config->res.cpus);
	if (ret)
		goto err_free;

	/* The tree is the record of this kernel's PCI devices; that list stays empty */
	ret = mk_copy_platform_devices(config, instance);
	if (ret)
		goto err_free;

	/* Its host gave it none if it was not asked for a channel either */
	ret = mk_instance_map_force_halt(instance, MK_DT_FORCE_HALT);
	if (ret && ret != -ENOENT)
		goto err_free;

	ret = mk_instance_publish(instance);
	if (ret) {
		mk_instance_unmap_force_halt(instance);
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
	ret = mk_dt_parse(fdt, &config);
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
		goto out;
	if (mk_parent()->chan.rx && mk_ipi_request_irq(mk_parent()))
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
static int __init mk_instance_restore_from_manifest(void)
{
	int ret;

	if (!of_machine_is_compatible(MK_FDT_COMPATIBLE))
		return mk_self_init_host();

	/* Without its records a spawn would take itself for the host */
	ret = mk_self_restore_spawn();
	if (ret)
		panic("multikernel: spawn records not restored: %d\n", ret);
	return 0;
}

/* Run at early_initcall to enforce CPU restrictions before per-CPU allocations */
early_initcall(mk_instance_restore_from_manifest);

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

	if (!mk_parent())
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
