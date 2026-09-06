// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * The multikernel manifest: the device tree a spawn kernel boots from.
 * It is the instance's tree as the host generates it, with a /chosen
 * node carrying what only the boot handoff knows: the pool CPUs the
 * instance may receive later and the message ring addresses in both
 * directions. The spawn's OF core unflattens it like a tree from a
 * bootloader, so everything in it is read with the usual of_* helpers.
 *
 * The manifest travels on multikernel's own boot channel, separate from
 * KHO: a spawn kernel may use the real KHO channel for its own live
 * update within its partition. On x86 a dedicated setup_data type points
 * at the tree. Where a kernel boots from a device tree, that tree is the
 * manifest with the architecture's boot nodes added, see boot_dtb.c.
 */

#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/io.h>
#include <linux/kexec.h>
#include <linux/ioport.h>
#include <linux/libfdt.h>
#include <linux/of.h>
#include <linux/of_address.h>
#include <linux/sort.h>
#include <linux/unaligned.h>
#include <linux/multikernel.h>
#include <linux/multikernel_fw_park.h>

#include "internal.h"

/* Physical address of the manifest this kernel booted with, 0 if none */
static phys_addr_t mk_manifest_fdt_phys;

phys_addr_t mk_manifest_phys(void)
{
	return mk_manifest_fdt_phys;
}

bool mk_spawned(void)
{
	return mk_manifest_fdt_phys != 0;
}

/*
 * A kernel that takes over from its host is handed all of the machine's
 * RAM the host tree names, most of it outside the RAM it boots with. Like
 * its CPUs, the arch may have to make room for it before it lays out
 * memory, which comes before the tree is unflattened.
 */
static void __init mk_register_ram_from_host_tree(const void *fdt)
{
	int node, host_tree;

	node = fdt_path_offset(fdt, "/chosen");
	host_tree = node < 0 ? node : fdt_subnode_offset(fdt, node, "multikernel,host-tree");
	if (host_tree < 0)
		return;

	fdt_for_each_subnode(node, fdt, host_tree) {
		const void *reg;
		int len;

		if (strncmp(fdt_get_name(fdt, node, NULL), "memory@", 7))
			continue;
		reg = fdt_getprop(fdt, node, "reg", &len);
		if (reg && len == 2 * sizeof(u64))
			mk_register_ram(get_unaligned_be64(reg),
					     get_unaligned_be64(reg + sizeof(u64)));
	}
}

/**
 * mk_manifest_populate() - Accept the manifest handed over at boot
 * @fdt_phys: Physical address of the manifest FDT
 * @fdt_len: Size of the manifest FDT
 *
 * Called during early boot from the arch's boot data parsing (x86
 * setup_data) or with the boot tree itself. Validates the blob and
 * records its location for the instance restore path.
 */
void __init mk_manifest_populate(phys_addr_t fdt_phys, u64 fdt_len)
{
	void *fdt = NULL;
	int err = 0;

	pr_info("multikernel: processing manifest at 0x%llx (size: %llu)\n",
		fdt_phys, fdt_len);

	fdt = early_memremap(fdt_phys, fdt_len);
	if (!fdt) {
		pr_warn("multikernel: failed to memremap manifest (0x%llx)\n",
			fdt_phys);
		goto out;
	}

	err = fdt_check_header(fdt);
	if (err) {
		pr_warn("multikernel: manifest (0x%llx) is invalid: %d\n",
			fdt_phys, err);
		goto out;
	}

	err = fdt_node_check_compatible(fdt, 0, MK_FDT_COMPATIBLE);
	if (err) {
		pr_warn("multikernel: manifest (0x%llx) is incompatible with '%s': %d\n",
			fdt_phys, MK_FDT_COMPATIBLE, err);
		goto out;
	}

	mk_manifest_fdt_phys = fdt_phys;
	mk_register_ram_from_host_tree(fdt);

	pr_info("multikernel: manifest accepted\n");

out:
	if (fdt)
		early_memunmap(fdt, fdt_len);
	if (err)
		pr_warn("multikernel: ignoring invalid manifest\n");
}

/*
 * The host tree a spawn boots with: the multikernel,host-tree node of
 * its /chosen. User space hands it over at instance-create (the
 * machine's CPUs, RAM and PCI devices as the loader sees them); a spawn
 * created without one gets a node this kernel makes, naming only the
 * CPUs the spawn might receive through hotplug later: the unassigned
 * pool plus every other kernel's CPUs, minus the spawn's own. The spawn
 * enumerates its possible CPUs from the node's cpus property, since it
 * can only online a CPU whose physical ID it registered at boot.
 */
static int mk_phys_cpu_cmp(const void *a, const void *b)
{
	const mk_phys_cpu_t *x = a, *y = b;

	return *x < *y ? -1 : *x > *y;
}

static int mk_manifest_collect_cpus(struct mk_instance *target,
				    struct mk_cpu_set *pool)
{
	struct mk_instance *other;
	mk_phys_cpu_t id;
	unsigned int i;
	int ret = 0;

	mutex_lock(&mk_instance_mutex);
	list_for_each_entry(other, &mk_instance_list, list) {
		if (other == target)
			continue;
		mk_cpu_set_for_each(i, id, other->cpus) {
			ret = mk_cpu_set_add(pool, id);
			if (ret)
				break;
		}
		if (ret)
			break;
	}
	if (!ret && mk_pool) {
		mk_cpu_set_for_each(i, id, mk_pool->cpus) {
			ret = mk_cpu_set_add(pool, id);
			if (ret)
				break;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	/*
	 * The spawn assigns logical CPU ids in this list's order, and the
	 * pool set's insertion order churns with every instance create,
	 * delete and pool resize. Sort so a spawn's numbering does not
	 * depend on the host's operation history.
	 */
	if (!ret)
		sort(pool->ids, mk_cpu_set_count(pool), sizeof(*pool->ids),
		     mk_phys_cpu_cmp, NULL);
	return ret;
}

static int mk_manifest_add_host_tree(void *fdt, struct mk_instance *target)
{
	struct mk_cpu_set *pool;
	fdt64_t *cells;
	mk_phys_cpu_t id;
	unsigned int i, count;
	int ret;

	if (target->host_tree)
		return mk_dt_emit_host_tree(fdt, target);

	pool = mk_cpu_set_alloc();
	if (!pool)
		return -ENOMEM;
	ret = mk_manifest_collect_cpus(target, pool);
	if (ret)
		goto out;
	count = mk_cpu_set_count(pool);
	cells = kmalloc_array(count + 1, sizeof(*cells), GFP_KERNEL);
	if (!cells) {
		ret = -ENOMEM;
		goto out;
	}
	mk_cpu_set_for_each(i, id, pool)
		cells[i] = cpu_to_fdt64(id);

	ret = fdt_begin_node(fdt, "multikernel,host-tree");
	if (!ret && count)
		ret = fdt_property(fdt, "cpus", cells, count * sizeof(*cells));
	if (!ret)
		ret = fdt_end_node(fdt);
	kfree(cells);
out:
	mk_cpu_set_free(pool);
	return ret;
}

/*
 * The memory the takeover machinery itself lives in, which a backup
 * must never treat as free after fencing the host: both ends' message
 * rings, each image's boot tree page, and the pool park set. Fenced
 * CPUs run the park loop and wait in their cells, and
 * mk_has_pending_shutdown() reads the IPI area for as long as the
 * backup runs. Published as (base, size) pairs.
 */
#define MK_RESERVED_PAIRS 80

struct mk_preserved {
	struct list_head list;
	u64 base;
	u64 size;
};

#define MK_PRESERVED_PROP "multikernel,preserved-memory"

static LIST_HEAD(mk_preserved_list);
static DEFINE_SPINLOCK(mk_preserved_lock);
static int mk_preserved_count;

/*
 * Some memory outlives the kernel that allocated it: the GIC's LPI
 * tables, for one, stay in use once enabled and cannot be moved. Every
 * spawn is told about it, so that one taking over from this kernel does
 * not hand it out again.
 */
int mk_preserve_range(phys_addr_t base, u64 size)
{
	struct mk_preserved *p = kmalloc(sizeof(*p), GFP_ATOMIC);

	if (!p)
		return -ENOMEM;
	p->base = base;
	p->size = size;
	spin_lock(&mk_preserved_lock);
	list_add_tail(&p->list, &mk_preserved_list);
	mk_preserved_count++;
	spin_unlock(&mk_preserved_lock);
	return 0;
}

bool mk_range_preserved(phys_addr_t base, u64 size)
{
	struct mk_preserved *p;

	guard(spinlock)(&mk_preserved_lock);
	list_for_each_entry(p, &mk_preserved_list, list)
		if (base >= p->base && base + size <= p->base + p->size)
			return true;
	return false;
}

/*
 * The kernel that allocated it may be long gone: a successor reuses the
 * GIC's tables in place and never reports them itself. So what this
 * kernel was told to preserve, it passes on too.
 */
static int __init mk_inherit_preserved(void)
{
	u64 base, size;
	int i, n;

	n = of_property_count_u64_elems(of_chosen, MK_PRESERVED_PROP);
	for (i = 0; i + 1 < n; i += 2) {
		if (of_property_read_u64_index(of_chosen, MK_PRESERVED_PROP, i, &base) ||
		    of_property_read_u64_index(of_chosen, MK_PRESERVED_PROP, i + 1, &size))
			return -EINVAL;
		if (mk_preserve_range(base, size))
			return -ENOMEM;
	}
	return 0;
}
core_initcall(mk_inherit_preserved);

/*
 * A reserved-memory region without no-map is still System RAM, so a
 * successor would adopt it with the rest of the host's memory and hand
 * it out. What firmware set it aside for, a log for the next boot for
 * one, outlives this kernel. Keep every region with a static reg from
 * the spawns: a reusable one is memory any kernel may use, and one
 * placed at boot has no reg.
 */
static int __init mk_preserve_reserved_memory(void)
{
	struct device_node *parent __free(device_node) =
		of_find_node_by_path("/reserved-memory");
	struct resource res;
	int i, ret;

	if (!parent)
		return 0;

	for_each_available_child_of_node_scoped(parent, child) {
		if (of_property_read_bool(child, "reusable"))
			continue;
		for (i = 0; !of_address_to_resource(child, i, &res); i++) {
			ret = mk_preserve_range(res.start, resource_size(&res));
			if (ret)
				return ret;
		}
	}
	return 0;
}
early_initcall(mk_preserve_reserved_memory);

struct mk_reserved_ranges {
	u64 *pair;
	int n;
	int cap;
};

static int mk_reserved_add(struct mk_reserved_ranges *r, u64 base, u64 size)
{
	if (r->n == r->cap)
		return -E2BIG;
	r->pair[2 * r->n] = base;
	r->pair[2 * r->n + 1] = size;
	r->n++;
	return 0;
}

static int mk_manifest_add_reserved(void *fdt, struct kimage *image)
{
	struct mk_reserved_ranges r;
	struct mk_instance *other;
	struct mk_preserved *p;
	int ret = 0, i, first_preserved, n_preserved;
	fdt64_t *cells;

	r.cap = MK_RESERVED_PAIRS + READ_ONCE(mk_preserved_count);
	r.pair = kmalloc_array(2 * r.cap, sizeof(*r.pair), GFP_KERNEL);
	if (!r.pair)
		return -ENOMEM;
	r.n = 0;

	if (mk_self->ipi_data)
		ret = mk_reserved_add(&r, mk_self->ipi_phys,
				      (u64)mk_self->ipi_pages << PAGE_SHIFT);
	/* This instance's own ring, if it has one, and boot tree */
	if (!ret && image->mk_instance->ipi_phys)
		ret = mk_reserved_add(&r, image->mk_instance->ipi_phys,
				      (u64)image->mk_instance->ipi_pages << PAGE_SHIFT);
	if (!ret)
		ret = mk_reserved_add(&r, image->mk_instance->manifest_phys,
				      MK_MANIFEST_SIZE);

	mutex_lock(&mk_instance_mutex);
	list_for_each_entry(other, &mk_instance_list, list) {
		if (ret)
			break;
		if (other == mk_self)
			continue;
		if (other->ipi_data)
			ret = mk_reserved_add(&r, other->ipi_phys,
					      (u64)other->ipi_pages << PAGE_SHIFT);
		if (!ret && other->manifest_phys)
			ret = mk_reserved_add(&r, other->manifest_phys,
					      MK_MANIFEST_SIZE);
	}
	mutex_unlock(&mk_instance_mutex);

	first_preserved = r.n;
	spin_lock(&mk_preserved_lock);
	list_for_each_entry(p, &mk_preserved_list, list) {
		if (ret)
			break;
		ret = mk_reserved_add(&r, p->base, p->size);
	}
	spin_unlock(&mk_preserved_lock);
	n_preserved = r.n - first_preserved;

	if (!ret) {
		int pairs = mk_arch_pool_park_regions(r.pair + 2 * r.n, r.cap - r.n);

		if (pairs < 0)
			ret = pairs;
		else
			r.n += pairs;
	}
	if (ret)
		goto out;

	cells = (fdt64_t *)r.pair;
	for (i = 0; i < 2 * r.n; i++)
		cells[i] = cpu_to_fdt64(r.pair[i]);
	ret = fdt_property(fdt, "multikernel,reserved-memory", cells,
			   2 * r.n * sizeof(*cells));
	if (!ret && n_preserved)
		ret = fdt_property(fdt, MK_PRESERVED_PROP,
				   cells + 2 * first_preserved,
				   2 * n_preserved * sizeof(*cells));
out:
	kfree(r.pair);
	return ret;
}

struct mk_manifest_ctx {
	struct kimage *image;
	struct mk_instance *instance;
};

static int mk_manifest_chosen(void *fdt, void *data)
{
	struct mk_manifest_ctx *ctx = data;
	struct kimage *image = ctx->image;
	int ret;

	ret = mk_manifest_add_reserved(fdt, image);
	if (ret)
		return ret;

	if (mk_self->ipi_data) {
		ret = fdt_property_u64(fdt, "multikernel,host-ipi-buffer",
				       mk_self->ipi_phys);
		if (!ret)
			ret = fdt_property_u32(fdt, "multikernel,host-ipi-pages",
					       mk_self->ipi_pages);
		/* The boot CPU can never join the pool, so it stays ours */
		if (!ret)
			ret = fdt_property_u64(fdt, "multikernel,host-ipi-cpu",
					       arch_cpu_physical_id(0));
		if (ret)
			return ret;
	}

	if (image->mk_instance->ipi_phys) {
		ret = fdt_property_u64(fdt, MK_DT_IPI_BUFFER,
				       (u64)image->mk_instance->ipi_phys);
		if (!ret)
			ret = fdt_property_u32(fdt, "multikernel,ipi-pages",
					       image->mk_instance->ipi_pages);
		if (ret)
			return ret;
	}

	/* Without these, the framebuffer's reg does not translate */
	if (ctx->instance->framebuffer) {
		ret = fdt_property_u32(fdt, "#address-cells", 2);
		if (!ret)
			ret = fdt_property_u32(fdt, "#size-cells", 2);
		if (!ret)
			ret = fdt_property(fdt, "ranges", NULL, 0);
		if (ret)
			return ret;
	}

	if (ctx->instance->may_fence) {
		ret = fdt_property_u32(fdt, MK_DT_FLAGS, MK_BOOT_MAY_FENCE);
		if (ret)
			return ret;
	}

	ret = mk_arch_manifest_chosen(fdt, ctx->instance);
	if (ret)
		return ret;

	/* A node's properties precede its subnodes: those close /chosen */
	ret = mk_dt_emit_framebuffer(fdt, ctx->instance);
	if (!ret)
		ret = mk_manifest_add_host_tree(fdt, ctx->instance);
	/* A backup, which user space arms with a host tree, takes over buses */
	if (!ret && ctx->instance->host_tree)
		ret = mk_dt_emit_pci_buses(fdt);
	return ret;
}

/**
 * mk_manifest_finalize - Write the boot tree for a spawn
 * @image: The multikernel kimage being executed
 *
 * Generates the instance's device tree into its manifest page, with
 * /chosen carrying the boot handoff.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_manifest_finalize(struct kimage *image)
{
	struct mk_manifest_ctx ctx = { .image = image };
	struct mk_instance *instance;
	void *fdt;
	int ret;

	if (image->mk_id <= 0) {
		pr_warn("%s: called without valid multikernel target\n", __func__);
		return -EINVAL;
	}


	instance = mk_instance_find(image->mk_id);
	if (!instance) {
		pr_err("Target multikernel instance %d not found\n", image->mk_id);
		return -ENOENT;
	}

	ctx.instance = instance;
	mk_virtio_table_reset(instance);
	fdt = phys_to_virt(instance->manifest_phys);
	ret = mk_dt_emit_boot_tree(instance, fdt, MK_MANIFEST_SIZE, mk_manifest_chosen,
				   &ctx);
	if (ret) {
		pr_err("Failed to write the boot tree for instance %d: %d\n",
		       image->mk_id, ret);
		mk_instance_put(instance);
		return ret == -FDT_ERR_NOSPACE ? -ENOSPC : ret;
	}

	pr_info("multikernel: boot tree for instance %d written (%u bytes)\n",
		image->mk_id, fdt_totalsize(fdt));
	mk_instance_put(instance);
	return 0;
}
