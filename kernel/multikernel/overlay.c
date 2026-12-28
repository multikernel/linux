// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * Multikernel Device Tree Overlay Support
 *
 * Provides /sys/fs/multikernel/overlays/ for dynamic resource adjustments
 * via Device Tree overlays. Each overlay is tracked as an independent
 * transaction that can be applied and rolled back atomically.
 */

#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/list.h>
#include <linux/kernfs.h>
#include <linux/seq_file.h>
#include <linux/of.h>
#include <linux/of_fdt.h>
#include <linux/libfdt.h>
#include <linux/numa.h>
#include <linux/pci.h>
#include <linux/memory_hotplug.h>
#include <linux/sort.h>
#include <linux/kstrtox.h>
#include <linux/multikernel.h>
#include "internal.h"

#define MK_OVERLAY_MAX_SIZE (1024 * 1024)

/*
 * Parse a cpu@N node's reg property into a physical CPU ID. Accepts either
 * one 64-bit cell or one 32-bit cell.
 */
static int mk_overlay_parse_cpu_reg(const void *fdt, int item_node,
				    const char *name, mk_phys_cpu_t *cpu_id)
{
	const fdt32_t *reg;
	int len;

	reg = fdt_getprop(fdt, item_node, "reg", &len);
	if (!reg || (len != sizeof(fdt32_t) && len != sizeof(fdt64_t))) {
		pr_err("Invalid reg property in %s\n", name);
		return -EINVAL;
	}

	*cpu_id = of_read_number(reg, len / sizeof(fdt32_t));
	return 0;
}

/* Transaction status */
enum mk_overlay_tx_status {
	MK_OVERLAY_TX_APPLIED,
	MK_OVERLAY_TX_FAILED,
};

/* Overlay transaction descriptor */
struct mk_overlay_tx {
	int id;                          /* Transaction ID (user-facing) */
	enum mk_overlay_tx_status status;
	char target_path[128];           /* Target path of the first fragment */
	char resources[256];             /* Affected resources description */
	void *dtbo_data;                 /* Copy of original overlay blob */
	size_t dtbo_size;                /* Size of overlay blob */
	struct kernfs_node *dir_kn;      /* Kernfs directory node */
	struct list_head list;           /* Link in global transaction list */
	struct list_head journal;        /* Applied effects, in apply order */
};

/*
 * One resource action that took effect. Rollback reads these entries and
 * never replays the overlay blob, so only what really happened is undone.
 * String fields point into tx->dtbo_data and stay valid while the
 * transaction lives.
 */
enum mk_journal_kind {
	MK_JOURNAL_POOL_MEM_REMOVED,
	MK_JOURNAL_POOL_MEM_ADDED,
	MK_JOURNAL_POOL_CPU_ADDED,
	MK_JOURNAL_POOL_CPU_REMOVED,
	MK_JOURNAL_POOL_DEV_ADDED,
	MK_JOURNAL_POOL_DEV_REMOVED,
	MK_JOURNAL_INST_MEM_ADDED,
	MK_JOURNAL_INST_MEM_REMOVED,
	MK_JOURNAL_INST_CPU_ADDED,
	MK_JOURNAL_INST_CPU_REMOVED,
	MK_JOURNAL_INST_DEV_ADDED,
	MK_JOURNAL_INST_DEV_REMOVED,
	MK_JOURNAL_INSTANCE_CREATED,
	MK_JOURNAL_INSTANCE_REMOVED,	/* irreversible */
	MK_JOURNAL_IOMMU_CLAIMED,	/* irreversible */
};

struct mk_journal_entry {
	enum mk_journal_kind kind;
	u64 base;
	u64 size;
	mk_phys_cpu_t cpu;
	u16 domain;
	u8 bus, devfn;
	u32 flags;
	int node;
	int instance_id;
	u64 instance_serial;
	u32 mem_type;
	struct mk_holder from;         /* holder before the move */
	struct mk_holder to;           /* holder the move went to */
	const char *label;             /* pool device label, into tx->dtbo_data */
	const char *name;              /* instance name, into tx->dtbo_data */
	const char *driver;            /* instance device driver, into tx->dtbo_data */
	struct list_head list;
};

/*
 * Records one effect before its action runs; the caller fills the fields,
 * drops the entry with mk_journal_del() when the action fails.
 */
static struct mk_journal_entry *mk_journal_add(struct mk_overlay_tx *tx,
					       enum mk_journal_kind kind)
{
	struct mk_journal_entry *e;

	e = kzalloc(sizeof(*e), GFP_KERNEL);
	if (!e)
		return NULL;

	e->kind = kind;
	e->node = NUMA_NO_NODE;
	list_add_tail(&e->list, &tx->journal);
	return e;
}

static void mk_journal_del(struct mk_journal_entry *e)
{
	list_del(&e->list);
	kfree(e);
}

static int mk_journal_count(struct mk_overlay_tx *tx)
{
	return list_count_nodes(&tx->journal);
}

static void mk_journal_free(struct mk_overlay_tx *tx)
{
	struct mk_journal_entry *e, *tmp;

	list_for_each_entry_safe(e, tmp, &tx->journal, list)
		kfree(e);

	INIT_LIST_HEAD(&tx->journal);
}

static struct mk_holder mk_holder_self(void)
{
	struct mk_holder h = { .kind = MK_HOLDER_SELF };

	return h;
}

static struct mk_holder mk_holder_pool(void)
{
	struct mk_holder h = { .kind = MK_HOLDER_POOL };

	return h;
}

static struct mk_holder mk_holder_instance(const struct mk_instance *instance)
{
	struct mk_holder h;

	h.kind = MK_HOLDER_INSTANCE;
	h.instance_id = instance->id;
	h.instance_serial = instance->serial;
	return h;
}

/* An instance survives its id only while its serial does */
static bool mk_holder_eq(const struct mk_holder *a, const struct mk_holder *b)
{
	if (a->kind != b->kind)
		return false;
	return a->kind != MK_HOLDER_INSTANCE ||
	       (a->instance_id == b->instance_id &&
		a->instance_serial == b->instance_serial);
}

static bool mk_range_covers(const struct mk_range *range, u64 base, u64 size)
{
	return range->res.start <= base && range->res.end >= base + size - 1;
}

/*
 * Who holds a resource right now. The pool and the instances account for
 * what they own, so there is no second truth here to disagree with.
 */
static struct mk_holder mk_who_holds_cpu(mk_phys_cpu_t cpu_id)
{
	struct mk_instance *instance;
	struct mk_holder h;

	if (mk_cpus_held(&mk_pool, cpu_id))
		return mk_holder_pool();

	mutex_lock(&mk_instance_mutex);
	list_for_each_entry(instance, &mk_self->children, list) {
		if (mk_cpu_set_contains(&instance->res.cpus, cpu_id)) {
			h = mk_holder_instance(instance);
			mutex_unlock(&mk_instance_mutex);
			return h;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	return mk_holder_self();
}

static struct mk_holder mk_who_holds_mem(u64 base, u64 size)
{
	struct mk_instance *instance;
	struct mk_range *range;
	struct mk_holder h;

	mutex_lock(&mk_instance_mutex);
	list_for_each_entry(instance, &mk_self->children, list) {
		range = mk_range_find(&instance->res.memory, base);
		if (range && mk_range_covers(range, base, size)) {
			h = mk_holder_instance(instance);
			mutex_unlock(&mk_instance_mutex);
			return h;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	guard(mutex)(&mk_resources_lock);
	range = mk_range_find(&mk_pool.memory, base);
	if (range && mk_range_covers(range, base, size)) {
		struct mk_chunk *chunk = container_of(range, struct mk_chunk, range);

		if (gen_pool_has_addr(chunk->range.alloc, base, size))
			return mk_holder_pool();
	}

	return mk_holder_self();
}

static struct mk_holder mk_who_holds_dev(u16 domain, u8 bus, u8 devfn)
{
	struct mk_instance *instance;
	struct mk_holder h;

	if (mk_pci_held(&mk_pool, domain, bus, devfn))
		return mk_holder_pool();

	mutex_lock(&mk_instance_mutex);
	list_for_each_entry(instance, &mk_self->children, list) {
		if (mk_pci_held(&instance->res, domain, bus, devfn)) {
			h = mk_holder_instance(instance);
			mutex_unlock(&mk_instance_mutex);
			return h;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	return mk_holder_self();
}

struct kernfs_node *mk_overlay_root_kn;          /* /sys/fs/multikernel/overlays */
static LIST_HEAD(mk_overlay_tx_list);            /* List of all transactions */
/*
 * Serializes every user-driven reconfiguration of this kernel's resources:
 * the transaction list, overlay application and rollback, and the baseline
 * write in kernfs.c. Two writers would otherwise run pool moves at once.
 * An instance starts under it too, so that no move sees it half started.
 * Taken before an instance's image_lock.
 */
DEFINE_MUTEX(mk_overlay_mutex);
static atomic_t mk_overlay_next_id = ATOMIC_INIT(1); /* Next transaction ID */

static const char *mk_overlay_status_str(enum mk_overlay_tx_status status)
{
	return status == MK_OVERLAY_TX_APPLIED ? "applied" : "failed";
}

/* The files of a transaction directory, tx_N */

static int tx_id_seq_show(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *of = sf->private;
	struct mk_overlay_tx *tx = of->kn->priv;

	seq_printf(sf, "%d\n", tx->id);
	return 0;
}

static int tx_status_seq_show(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *of = sf->private;
	struct mk_overlay_tx *tx = of->kn->priv;

	seq_printf(sf, "%s\n", mk_overlay_status_str(tx->status));
	return 0;
}

static int tx_instance_seq_show(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *of = sf->private;
	struct mk_overlay_tx *tx = of->kn->priv;

	seq_printf(sf, "%s\n", tx->target_path);
	return 0;
}

static int tx_resources_seq_show(struct seq_file *sf, void *v)
{
	struct kernfs_open_file *of = sf->private;
	struct mk_overlay_tx *tx = of->kn->priv;

	seq_printf(sf, "%s\n", tx->resources);
	return 0;
}

static ssize_t tx_dtbo_read(struct kernfs_open_file *of, char *buf,
			     size_t nbytes, loff_t off)
{
	struct mk_overlay_tx *tx = of->kn->priv;

	if (off >= tx->dtbo_size)
		return 0;

	if (off + nbytes > tx->dtbo_size)
		nbytes = tx->dtbo_size - off;

	memcpy(buf, (char *)tx->dtbo_data + off, nbytes);
	return nbytes;
}

static const struct {
	const char *name;
	struct kernfs_ops ops;
} mk_overlay_tx_files[] = {
	{ "id",		{ .seq_show = tx_id_seq_show } },
	{ "status",	{ .seq_show = tx_status_seq_show } },
	{ "instance",	{ .seq_show = tx_instance_seq_show } },
	{ "resources",	{ .seq_show = tx_resources_seq_show } },
	{ "dtbo",	{ .read = tx_dtbo_read } },
};

/*
 * Overlay format
 *
 * A transaction is a device tree overlay with any number of fragments.
 * Each fragment names what it modifies with the standard target-path
 * property and carries its operations under __overlay__:
 *
 *   fragment@0 {
 *     target-path = "/resources";		the pool this kernel manages
 *     __overlay__ {
 *       memory-add    { memory@0 { size = <u64>; numa-node-id = <u32>; }; };
 *       memory-remove { memory@0 { reg = <u64 base, u64 size>; }; };
 *       cpu-add       { cpu@0 { reg = <u64 cpuid>; }; };
 *       cpu-remove    { cpu@0 { reg = <u64 cpuid>; }; };
 *       device-add    { pci@0 { pci-id = "DDDD:BB:SS.F"; label = "enp9s0"; }; };
 *       device-remove { pci@0 { pci-id = "DDDD:BB:SS.F"; }; };
 *     };
 *   };
 *
 *   fragment@1 {
 *     target-path = "/instances/db";		an existing instance
 *     __overlay__ {
 *       memory-add    { memory@0 { reg = <u64 base, u64 size>; numa-node-id = <u32>; }; };
 *       memory-remove { memory@0 { reg = <u64 base, u64 size>; }; };
 *       cpu-add       { cpu@0 { reg = <u64 cpuid>; numa-node-id = <u32>; }; };
 *       cpu-remove    { cpu@0 { reg = <u64 cpuid>; }; };
 *       device-add    { pci@0 { pci-id = "DDDD:BB:SS.F"; driver = "vfio-pci"; }; };
 *       device-remove { pci@0 { pci-id = "DDDD:BB:SS.F"; }; };
 *       iommu-add     { dmar@0 { reg = <u64 base>; }; };	this kernel only
 *     };
 *   };
 *
 *   fragment@2 {
 *     target-path = "/instances";		the instance namespace
 *     __overlay__ {
 *       instance-create { instance-name = "db"; id = <N>; resources { ... };
 *                         chosen { multikernel,host-tree { ... }; }; };
 *       instance-remove { instance-name = "db"; };
 *     };
 *   };
 *
 * Operation names read from the target's point of view: under /resources,
 * cpu-add hands a CPU of this kernel to the pool and cpu-remove takes a
 * free pool CPU back.
 *
 * iommu-add takes over an IOMMU unit of this kernel's fenced host, by its
 * register base, once user space has stopped every device the host may
 * have left running behind it.
 *
 * Fragments are processed in ascending unit-address order. Within a
 * fragment the order is instance-create, memory-remove, memory-add,
 * cpu-remove, cpu-add, device-remove, device-add, iommu-add,
 * instance-remove, so
 * that a resource is released by its source before its destination
 * acquires it. A /resources fragment moves memory-remove after
 * cpu-remove and device-remove instead, so resources leave the pool as
 * CPU, device, memory and join it as memory, CPU, device: the pool park
 * area lives in pool memory and cannot be released until the pool CPUs
 * that run on it have come back, so a single fragment that returns the
 * CPUs and removes the last chunk has to do the CPUs first. Rollback
 * never replays the overlay blob: it undoes the effects the transaction
 * recorded, in reverse of the order they took effect in.
 */

#define MK_OVERLAY_POOL_PATH		"/resources"
#define MK_OVERLAY_INSTANCES_PATH	"/instances"
#define MK_OVERLAY_INSTANCE_PREFIX	"/instances/"

enum mk_overlay_target_kind {
	MK_OVERLAY_TARGET_POOL,
	MK_OVERLAY_TARGET_INSTANCE,
	MK_OVERLAY_TARGET_INSTANCES,
};

struct mk_overlay_target {
	enum mk_overlay_target_kind kind;
	const char *path;
	struct mk_instance *instance;
};

#define MK_OVERLAY_FRAGMENT_PREFIX	"fragment@"

struct mk_overlay_fragment {
	u32 unit;
	int node;
};

static int mk_overlay_fragment_cmp(const void *a, const void *b)
{
	const struct mk_overlay_fragment *x = a;
	const struct mk_overlay_fragment *y = b;

	if (x->unit == y->unit)
		return 0;

	return x->unit < y->unit ? -1 : 1;
}

/* The unit address of a fragment@N node as it is written, NULL for any other */
static const char *mk_overlay_fragment_unit(const void *fdt, int node)
{
	const char *name = fdt_get_name(fdt, node, NULL);

	if (!name || !str_has_prefix(name, MK_OVERLAY_FRAGMENT_PREFIX))
		return NULL;

	return name + strlen(MK_OVERLAY_FRAGMENT_PREFIX);
}

/**
 * mk_overlay_collect_fragments - Gather fragment@N nodes in unit-address order
 * @fdt: Overlay blob
 * @out: Receives the caller-freed array of fragments
 *
 * Returns the number of fragments, or a negative error code.
 */
static int mk_overlay_collect_fragments(const void *fdt,
					struct mk_overlay_fragment **out)
{
	struct mk_overlay_fragment *frags;
	int node, n = 0;

	fdt_for_each_subnode(node, fdt, 0) {
		if (mk_overlay_fragment_unit(fdt, node))
			n++;
	}

	if (!n)
		return -EINVAL;

	frags = kcalloc(n, sizeof(*frags), GFP_KERNEL);
	if (!frags)
		return -ENOMEM;

	n = 0;
	fdt_for_each_subnode(node, fdt, 0) {
		const char *unit = mk_overlay_fragment_unit(fdt, node);

		if (!unit)
			continue;

		if (kstrtou32(unit, 16, &frags[n].unit)) {
			pr_err("Overlay: '%s' has no valid unit address\n",
			       fdt_get_name(fdt, node, NULL));
			kfree(frags);
			return -EINVAL;
		}

		frags[n].node = node;
		n++;
	}

	sort(frags, n, sizeof(*frags), mk_overlay_fragment_cmp, NULL);
	*out = frags;
	return n;
}

/**
 * mk_overlay_parse_metadata - Extract display metadata from an overlay
 *
 * The transaction is described by the target path of its first fragment
 * and by the optional mk,resources string at the overlay root.
 */
static void mk_overlay_parse_metadata(struct mk_overlay_tx *tx, const void *fdt)
{
	struct mk_overlay_fragment *frags;
	const char *prop;
	int len, nr;

	strscpy(tx->target_path, "unknown", sizeof(tx->target_path));
	strscpy(tx->resources, "unknown", sizeof(tx->resources));

	prop = fdt_getprop(fdt, 0, "mk,resources", &len);
	if (prop && len > 0)
		strscpy(tx->resources, prop, sizeof(tx->resources));

	nr = mk_overlay_collect_fragments(fdt, &frags);
	if (nr < 0)
		return;

	prop = fdt_getprop(fdt, frags[0].node, "target-path", &len);
	if (prop && len > 0)
		strscpy(tx->target_path, prop, sizeof(tx->target_path));

	kfree(frags);
}

static int mk_overlay_resolve_target(struct mk_overlay_tx *tx, const void *fdt,
				     int fragment, struct mk_overlay_target *target)
{
	const char *path, *name;
	int len;

	path = fdt_getprop(fdt, fragment, "target-path", &len);
	if (!path || len <= 0 || path[len - 1] != '\0') {
		pr_err("Overlay tx%d: fragment without a valid target-path\n",
		       tx->id);
		return -EINVAL;
	}

	target->path = path;
	target->instance = NULL;

	if (!strcmp(path, MK_OVERLAY_POOL_PATH)) {
		if (mk_pool_empty()) {
			pr_err("Overlay tx%d: this kernel manages no pool, %s is not a valid target\n",
			       tx->id, path);
			return -EPERM;
		}
		target->kind = MK_OVERLAY_TARGET_POOL;
		return 0;
	}

	if (!strcmp(path, MK_OVERLAY_INSTANCES_PATH)) {
		target->kind = MK_OVERLAY_TARGET_INSTANCES;
		return 0;
	}

	if (strncmp(path, MK_OVERLAY_INSTANCE_PREFIX,
		    strlen(MK_OVERLAY_INSTANCE_PREFIX))) {
		pr_err("Overlay tx%d: unsupported target-path '%s'\n",
		       tx->id, path);
		return -EINVAL;
	}

	name = path + strlen(MK_OVERLAY_INSTANCE_PREFIX);
	if (!*name || strchr(name, '/')) {
		pr_err("Overlay tx%d: '%s' does not name an instance\n",
		       tx->id, path);
		return -EINVAL;
	}

	mutex_lock(&mk_instance_mutex);
	target->instance = mk_instance_find_by_name(name);
	mutex_unlock(&mk_instance_mutex);

	if (!target->instance) {
		pr_err("Overlay tx%d: instance '%s' not found\n", tx->id, name);
		return -ENOENT;
	}

	target->kind = MK_OVERLAY_TARGET_INSTANCE;
	return 0;
}

static const char *mk_overlay_target_name(const struct mk_overlay_target *target)
{
	if (target->kind == MK_OVERLAY_TARGET_INSTANCE)
		return target->instance->name;

	return target->path;
}

static int mk_overlay_check_resource_target(struct mk_overlay_tx *tx,
					    const struct mk_overlay_target *target,
					    const char *op_name)
{
	if (target->kind == MK_OVERLAY_TARGET_INSTANCES) {
		pr_err("Overlay tx%d: %s is not a resource holder, %s rejected\n",
		       tx->id, target->path, op_name);
		return -EINVAL;
	}

	return 0;
}

static int mk_overlay_check_namespace_target(struct mk_overlay_tx *tx,
					     const struct mk_overlay_target *target,
					     const char *op_name)
{
	if (target->kind != MK_OVERLAY_TARGET_INSTANCES) {
		pr_err("Overlay tx%d: %s belongs under %s, not %s\n",
		       tx->id, op_name, MK_OVERLAY_INSTANCES_PATH, target->path);
		return -EINVAL;
	}

	return 0;
}

/* reg = <u64 base, u64 size>, stored as four big-endian cells */
static int mk_overlay_parse_mem_reg(const void *fdt, int item_node,
				    const char *name, u64 *base, u64 *size)
{
	const fdt32_t *reg;
	int len;

	reg = fdt_getprop(fdt, item_node, "reg", &len);
	if (!reg || len != 4 * (int)sizeof(fdt32_t)) {
		pr_err("Invalid reg property in %s\n", name);
		return -EINVAL;
	}

	*base = of_read_number(reg, 2);
	*size = of_read_number(reg + 2, 2);
	return 0;
}

static int mk_overlay_parse_mem_size(const void *fdt, int item_node,
				     const char *name, u64 *size)
{
	const fdt32_t *prop;
	int len;

	prop = fdt_getprop(fdt, item_node, "size", &len);
	if (!prop || len != 2 * (int)sizeof(fdt32_t)) {
		pr_err("Invalid size property in %s\n", name);
		return -EINVAL;
	}

	*size = of_read_number(prop, 2);
	if (!*size || !PAGE_ALIGNED(*size)) {
		pr_err("%s: size 0x%llx is not a positive page multiple\n",
		       name, *size);
		return -EINVAL;
	}

	return 0;
}

static int mk_overlay_parse_numa(const void *fdt, int item_node,
				 const char *name, int *node)
{
	const fdt32_t *prop;
	int len;

	*node = NUMA_NO_NODE;

	prop = fdt_getprop(fdt, item_node, "numa-node-id", &len);
	if (!prop)
		return 0;

	if (len != (int)sizeof(fdt32_t)) {
		pr_err("Invalid numa-node-id property in %s\n", name);
		return -EINVAL;
	}

	if (fdt32_to_cpu(*prop) >= MAX_NUMNODES) {
		pr_err("%s: numa-node-id %u out of range\n", name,
		       fdt32_to_cpu(*prop));
		return -EINVAL;
	}

	*node = (int)fdt32_to_cpu(*prop);
	return 0;
}

static u32 mk_overlay_parse_u32(const void *fdt, int item_node,
				const char *prop_name)
{
	const fdt32_t *prop;
	int len;

	prop = fdt_getprop(fdt, item_node, prop_name, &len);
	if (!prop || len != (int)sizeof(fdt32_t))
		return 0;

	return fdt32_to_cpu(*prop);
}

/* The pool picks the base of the memory it grows by, so an item gives a size */
static int mk_overlay_pool_memory_add(struct mk_overlay_tx *tx, const void *fdt,
				      int item_node, const char *name, int node)
{
	struct mk_journal_entry *e;
	u64 size;
	bool moved;
	int ret;

	if (fdt_getprop(fdt, item_node, "reg", NULL)) {
		pr_err("Overlay tx%d: %s adds pool memory by size, not by reg\n",
		       tx->id, name);
		return -EINVAL;
	}

	ret = mk_overlay_parse_mem_size(fdt, item_node, name, &size);
	if (ret)
		return ret;

	e = mk_journal_add(tx, MK_JOURNAL_POOL_MEM_ADDED);
	if (!e)
		return -ENOMEM;
	e->size = ALIGN(size, MHP_SUBSECTIONS_ALIGN);
	e->node = node;
	e->from = mk_holder_self();
	e->to = mk_holder_pool();

	ret = mk_pool_mem_grow(size, node, &e->base, &moved);
	if (!moved) {
		mk_journal_del(e);
		if (ret)
			pr_err("Overlay tx%d: cannot grow the pool by %llu MB: %d\n",
			       tx->id, size >> 20, ret);
	}
	return ret;
}

static int mk_overlay_pool_memory_remove(struct mk_overlay_tx *tx,
					 const void *fdt, int item_node,
					 const char *name, int node)
{
	struct mk_journal_entry *e;
	u64 base, size;
	bool moved;
	int ret;

	ret = mk_overlay_parse_mem_reg(fdt, item_node, name, &base, &size);
	if (ret)
		return ret;

	e = mk_journal_add(tx, MK_JOURNAL_POOL_MEM_REMOVED);
	if (!e)
		return -ENOMEM;
	e->base = base;
	e->size = size;
	e->node = node;
	e->from = mk_who_holds_mem(base, size);
	e->to = mk_holder_self();

	ret = mk_pool_mem_shrink(base, size, &moved);
	if (!moved) {
		mk_journal_del(e);
		if (ret)
			pr_err("Overlay tx%d: cannot take 0x%llx+0x%llx out of the pool: %d\n",
			       tx->id, base, size, ret);
	}
	return ret;
}

/**
 * mk_overlay_op_memory - Move the memory listed under a memory-* node
 * @add: True for memory-add, false for memory-remove
 *
 * An instance item names its range. The pool is asked by size when it
 * grows and by range when it shrinks, so its two directions share nothing.
 */
static int mk_overlay_op_memory(struct mk_overlay_tx *tx, const void *fdt,
				int op_node,
				const struct mk_overlay_target *target,
				bool add)
{
	int item_node, ret;

	ret = mk_overlay_check_resource_target(tx, target, add ? "memory-add" :
								  "memory-remove");
	if (ret)
		return ret;

	fdt_for_each_subnode(item_node, fdt, op_node) {
		struct mk_journal_entry *e;
		const char *name = fdt_get_name(fdt, item_node, NULL);
		u64 base, size;
		u32 mem_type;
		bool moved;
		int node;

		if (!name || strncmp(name, "memory@", 7))
			continue;

		ret = mk_overlay_parse_numa(fdt, item_node, name, &node);
		if (ret)
			return ret;

		if (target->kind == MK_OVERLAY_TARGET_POOL) {
			if (add)
				ret = mk_overlay_pool_memory_add(tx, fdt, item_node,
								 name, node);
			else
				ret = mk_overlay_pool_memory_remove(tx, fdt,
								    item_node, name,
								    node);
			if (ret)
				return ret;
			continue;
		}

		ret = mk_overlay_parse_mem_reg(fdt, item_node, name, &base,
					       &size);
		if (ret)
			return ret;

		mem_type = mk_overlay_parse_u32(fdt, item_node, "mem-type");

		e = mk_journal_add(tx, add ? MK_JOURNAL_INST_MEM_ADDED :
					     MK_JOURNAL_INST_MEM_REMOVED);
		if (!e)
			return -ENOMEM;
		e->base = base;
		e->size = size;
		e->node = node;
		e->instance_id = target->instance->id;
		e->instance_serial = target->instance->serial;
		e->mem_type = mem_type;
		e->from = mk_who_holds_mem(base, size);
		e->to = add ? mk_holder_instance(target->instance) :
			      mk_holder_pool();

		if (add)
			ret = mk_send_mem_add(target->instance->id,
					      base >> PAGE_SHIFT,
					      size >> PAGE_SHIFT, (u32)node,
					      mem_type, &moved);
		else
			ret = mk_send_mem_remove(target->instance->id,
						 base >> PAGE_SHIFT,
						 size >> PAGE_SHIFT, &moved);
		if (!moved) {
			mk_journal_del(e);
			if (ret < 0) {
				pr_err("Overlay tx%d: cannot move memory 0x%llx-0x%llx %s %s: %d\n",
				       tx->id, base, base + size - 1,
				       add ? "to" : "from",
				       target->instance->name, ret);
			}
			return ret;
		}
		if (ret < 0) {
			pr_err("Overlay tx%d: move of memory 0x%llx-0x%llx %s %s partly done: %d\n",
			       tx->id, base, base + size - 1,
			       add ? "to" : "from", target->instance->name, ret);
			return ret;
		}
	}

	return 0;
}

/**
 * mk_overlay_op_cpu - Move the CPUs listed under a cpu-add or cpu-remove node
 * @give: True to hand the CPUs to the target, false to take them back
 */
static int mk_overlay_op_cpu(struct mk_overlay_tx *tx, const void *fdt,
			     int op_node, const struct mk_overlay_target *target,
			     bool give)
{
	int item_node, ret;

	ret = mk_overlay_check_resource_target(tx, target, "cpu operation");
	if (ret)
		return ret;

	fdt_for_each_subnode(item_node, fdt, op_node) {
		struct mk_journal_entry *e;
		const char *name = fdt_get_name(fdt, item_node, NULL);
		mk_phys_cpu_t cpu_id;
		bool moved;
		int node;
		u32 flags;

		if (!name || strncmp(name, "cpu@", 4))
			continue;

		ret = mk_overlay_parse_cpu_reg(fdt, item_node, name, &cpu_id);
		if (ret)
			return ret;

		ret = mk_overlay_parse_numa(fdt, item_node, name, &node);
		if (ret)
			return ret;

		flags = mk_overlay_parse_u32(fdt, item_node, "flags");

		e = mk_journal_add(tx, target->kind == MK_OVERLAY_TARGET_POOL ?
				   (give ? MK_JOURNAL_POOL_CPU_ADDED :
					   MK_JOURNAL_POOL_CPU_REMOVED) :
				   (give ? MK_JOURNAL_INST_CPU_ADDED :
					   MK_JOURNAL_INST_CPU_REMOVED));
		if (!e)
			return -ENOMEM;
		e->cpu = cpu_id;
		e->node = node;
		e->flags = flags;
		e->from = mk_who_holds_cpu(cpu_id);
		if (target->kind == MK_OVERLAY_TARGET_POOL)
			e->to = give ? mk_holder_pool() : mk_holder_self();
		else {
			e->instance_id = target->instance->id;
			e->instance_serial = target->instance->serial;
			e->to = give ? mk_holder_instance(target->instance) :
				       mk_holder_pool();
		}

		if (target->kind == MK_OVERLAY_TARGET_POOL)
			ret = give ? mk_pool_cpu_add(cpu_id, &moved) :
				     mk_pool_cpu_remove(cpu_id, (u32)node, flags,
							&moved);
		else if (give)
			ret = mk_send_cpu_add(target->instance->id, cpu_id,
					      (u32)node, flags, &moved);
		else
			ret = mk_send_cpu_remove(target->instance->id, cpu_id,
						  &moved);

		if (!moved) {
			mk_journal_del(e);
			if (ret < 0) {
				pr_err("Overlay tx%d: cannot move CPU %llu %s %s: %d\n",
				       tx->id, cpu_id, give ? "to" : "from",
				       mk_overlay_target_name(target), ret);
			}
			return ret;
		}
		if (ret < 0) {
			pr_err("Overlay tx%d: move of CPU %llu %s %s partly done: %d\n",
			       tx->id, cpu_id, give ? "to" : "from",
			       mk_overlay_target_name(target), ret);
			return ret;
		}
	}

	return 0;
}

/**
 * mk_overlay_op_device - Move the devices listed under a device-* node
 * @give: True to hand the devices to the target, false to take them back
 */
static int mk_overlay_op_device(struct mk_overlay_tx *tx, const void *fdt,
				int op_node,
				const struct mk_overlay_target *target,
				bool give)
{
	int item_node, ret;

	ret = mk_overlay_check_resource_target(tx, target, "device operation");
	if (ret)
		return ret;

	fdt_for_each_subnode(item_node, fdt, op_node) {
		struct mk_journal_entry *e;
		const char *name = fdt_get_name(fdt, item_node, NULL);
		const char *driver, *label;
		u16 domain;
		u8 bus, devfn;
		bool moved;
		u32 flags;
		int len;

		if (!name || strncmp(name, "pci@", 4))
			continue;

		ret = mk_dt_parse_pci_id(fdt, item_node, &domain, &bus, &devfn);
		if (ret)
			return ret;

		driver = fdt_getprop(fdt, item_node, "driver", &len);
		label = fdt_getprop(fdt, item_node, "label", &len);
		if (label && strnlen(label, len) >= MK_PCI_LABEL_LEN) {
			pr_err("Overlay tx%d: device %04x:%02x:%02x.%x label "
			       "is longer than %d characters\n",
			       tx->id, domain, bus, PCI_SLOT(devfn),
			       PCI_FUNC(devfn), MK_PCI_LABEL_LEN - 1);
			return -EINVAL;
		}
		flags = mk_overlay_parse_u32(fdt, item_node, "flags");

		e = mk_journal_add(tx, target->kind == MK_OVERLAY_TARGET_POOL ?
				   (give ? MK_JOURNAL_POOL_DEV_ADDED :
					   MK_JOURNAL_POOL_DEV_REMOVED) :
				   (give ? MK_JOURNAL_INST_DEV_ADDED :
					   MK_JOURNAL_INST_DEV_REMOVED));
		if (!e)
			return -ENOMEM;
		e->domain = domain;
		e->bus = bus;
		e->devfn = devfn;
		e->flags = flags;
		e->label = label;
		e->driver = driver;
		e->from = mk_who_holds_dev(domain, bus, devfn);
		if (target->kind == MK_OVERLAY_TARGET_POOL)
			e->to = give ? mk_holder_pool() : mk_holder_self();
		else {
			e->instance_id = target->instance->id;
			e->instance_serial = target->instance->serial;
			e->to = give ? mk_holder_instance(target->instance) :
				       mk_holder_pool();
		}

		if (target->kind == MK_OVERLAY_TARGET_POOL)
			ret = give ? mk_pool_device_add(domain, bus, devfn,
							label, &moved) :
				     mk_pool_device_remove(domain, bus, devfn,
							   NULL, 0, &moved);
		else if (give)
			ret = mk_send_device_add(target->instance->id, domain,
						 bus, devfn, driver, flags,
						 &moved);
		else
			ret = mk_send_device_remove(target->instance->id,
						    domain, bus, devfn,
						    &moved);

		if (!moved) {
			mk_journal_del(e);
			if (ret < 0)
				pr_err("Overlay tx%d: cannot move device %04x:%02x:%02x.%x %s %s: %d\n",
				       tx->id, domain, bus, PCI_SLOT(devfn),
				       PCI_FUNC(devfn), give ? "to" : "from",
				       mk_overlay_target_name(target), ret);
			return ret;
		}
		if (ret < 0) {
			pr_err("Overlay tx%d: move of device %04x:%02x:%02x.%x %s %s partly done: %d\n",
			       tx->id, domain, bus, PCI_SLOT(devfn),
			       PCI_FUNC(devfn), give ? "to" : "from",
			       mk_overlay_target_name(target), ret);
			return ret;
		}
	}

	return 0;
}

static int mk_overlay_op_iommu_add(struct mk_overlay_tx *tx, const void *fdt,
				   int op_node,
				   const struct mk_overlay_target *target)
{
	int item_node, ret;

	if (target->kind != MK_OVERLAY_TARGET_INSTANCE ||
	    target->instance->id != mk_self->id) {
		pr_err("Overlay tx%d: iommu-add is for this kernel only, not %s\n",
		       tx->id, target->path);
		return -EINVAL;
	}
	if (!mk_host_fenced()) {
		pr_err("Overlay tx%d: iommu-add while the host runs\n", tx->id);
		return -EPERM;
	}

	fdt_for_each_subnode(item_node, fdt, op_node) {
		struct mk_journal_entry *e;
		const fdt64_t *reg;
		u64 base;
		int len;

		reg = fdt_getprop(fdt, item_node, "reg", &len);
		if (!reg || len != sizeof(*reg)) {
			pr_err("Overlay tx%d: iommu-add %s needs reg = <u64 base>\n",
			       tx->id, fdt_get_name(fdt, item_node, NULL));
			return -EINVAL;
		}
		base = fdt64_to_cpu(*reg);

		e = mk_journal_add(tx, MK_JOURNAL_IOMMU_CLAIMED);
		if (!e)
			return -ENOMEM;
		e->base = base;

		ret = mk_arch_iommu_claim(base);
		if (ret) {
			pr_err("Overlay tx%d: cannot take over IOMMU %llx: %d\n",
			       tx->id, base, ret);
			mk_journal_del(e);
			return ret;
		}
	}
	return 0;
}

/**
 * mk_overlay_instance_name - Read and validate an instance-name property
 *
 * Returns the name, or NULL after logging why it is unusable.
 */
static const char *mk_overlay_instance_name(struct mk_overlay_tx *tx,
					    const void *fdt, int op_node,
					    const char *verb, const char *op_name)
{
	const char *name;
	int len;

	name = fdt_getprop(fdt, op_node, "instance-name", &len);
	if (!name || len <= 0 || name[len - 1] != '\0' || !name[0]) {
		pr_err("%s tx%d: %s requires a valid 'instance-name'\n",
		       verb, tx->id, op_name);
		return NULL;
	}

	if (strchr(name, '/')) {
		pr_err("%s tx%d: instance name '%s' must not contain '/'\n",
		       verb, tx->id, name);
		return NULL;
	}

	return name;
}

static int mk_overlay_op_instance_create(struct mk_overlay_tx *tx,
					 const void *fdt, int op_node,
					 const struct mk_overlay_target *target)
{
	struct mk_journal_entry *e;
	const char *instance_name;
	const fdt32_t *id_prop;
	int resources_node, chosen_node;
	int instance_id;
	int len, ret;

	ret = mk_overlay_check_namespace_target(tx, target, "instance-create");
	if (ret)
		return ret;

	instance_name = mk_overlay_instance_name(tx, fdt, op_node, "Overlay",
						 "instance-create");
	if (!instance_name)
		return -EINVAL;

	id_prop = fdt_getprop(fdt, op_node, "id", &len);
	instance_id = (id_prop && len == (int)sizeof(fdt32_t)) ?
		      (int)fdt32_to_cpu(*id_prop) : -1;

	resources_node = fdt_subnode_offset(fdt, op_node, "resources");
	if (resources_node < 0) {
		pr_err("Overlay tx%d: instance-create requires a 'resources' subnode\n",
		       tx->id);
		return -EINVAL;
	}
	/* The boot handoff user space asks for, copied into /chosen at exec */
	chosen_node = fdt_subnode_offset(fdt, op_node, "chosen");

	e = mk_journal_add(tx, MK_JOURNAL_INSTANCE_CREATED);
	if (!e)
		return -ENOMEM;
	e->name = instance_name;

	mutex_lock(&mk_instance_mutex);

	if (mk_instance_find_by_name(instance_name)) {
		mutex_unlock(&mk_instance_mutex);
		pr_err("Overlay tx%d: instance '%s' already exists\n",
		       tx->id, instance_name);
		mk_journal_del(e);
		return -EEXIST;
	}

	if (instance_id >= 0 && idr_find(&mk_instance_idr, instance_id)) {
		mutex_unlock(&mk_instance_mutex);
		pr_err("Overlay tx%d: instance ID %d is already in use\n",
		       tx->id, instance_id);
		mk_journal_del(e);
		return -EEXIST;
	}

	ret = mk_create_instance_from_dtb(instance_name, instance_id, fdt,
					  chosen_node, resources_node);
	if (!ret) {
		struct mk_instance *created;

		created = mk_instance_find_by_name(instance_name);
		if (WARN_ON(!created)) {
			ret = -EINVAL;
		} else {
			e->instance_id = created->id;
			e->instance_serial = created->serial;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	if (ret) {
		mk_journal_del(e);
		pr_err("Overlay tx%d: cannot create instance '%s': %d\n",
		       tx->id, instance_name, ret);
	}
	return ret;
}

static bool mk_journal_instance_referenced(const struct mk_journal_entry *skip,
					   int instance_id,
					   u64 instance_serial);

/*
 * Destroy the instance an instance-remove names.
 */
static int mk_overlay_destroy_instance(struct mk_overlay_tx *tx,
				       const char *instance_name)
{
	struct mk_instance *instance;
	int ret;

	guard(mutex)(&mk_instance_mutex);

	instance = mk_instance_find_by_name(instance_name);
	if (!instance) {
		pr_err("Overlay tx%d: instance '%s' not found\n", tx->id,
		       instance_name);
		return -ENOENT;
	}

	if (mk_journal_instance_referenced(NULL, instance->id,
						  instance->serial)) {
		pr_err("Overlay tx%d: instance '%s' is still in a transaction's records\n", tx->id,
		       instance_name);
		return -EBUSY;
	}

	ret = mk_instance_destroy(instance);
	if (ret < 0)
		pr_err("Overlay tx%d: cannot remove instance '%s': %d\n",
		       tx->id, instance_name, ret);
	return ret;
}

static int mk_overlay_op_instance_remove(struct mk_overlay_tx *tx,
					 const void *fdt, int op_node,
					 const struct mk_overlay_target *target)
{
	struct mk_journal_entry *e;
	const char *instance_name;
	int ret;

	ret = mk_overlay_check_namespace_target(tx, target, "instance-remove");
	if (ret)
		return ret;

	instance_name = mk_overlay_instance_name(tx, fdt, op_node, "Overlay",
						 "instance-remove");
	if (!instance_name)
		return -EINVAL;

	e = mk_journal_add(tx, MK_JOURNAL_INSTANCE_REMOVED);
	if (!e)
		return -ENOMEM;
	e->name = instance_name;

	ret = mk_overlay_destroy_instance(tx, instance_name);
	if (ret < 0)
		mk_journal_del(e);
	return ret;
}

static int mk_overlay_fragment_overlay_node(struct mk_overlay_tx *tx,
					    const void *fdt, int fragment,
					    const struct mk_overlay_target *target)
{
	int overlay_node;

	overlay_node = fdt_subnode_offset(fdt, fragment, "__overlay__");
	if (overlay_node < 0)
		pr_err("Overlay tx%d: fragment for %s has no __overlay__ node\n",
		       tx->id, target->path);

	return overlay_node;
}

/*
 * In the order a fragment runs them: a resource is released by its source
 * before its destination acquires it.
 */
enum mk_overlay_op {
	MK_OVERLAY_OP_INSTANCE_CREATE,
	MK_OVERLAY_OP_MEMORY_REMOVE,
	MK_OVERLAY_OP_MEMORY_ADD,
	MK_OVERLAY_OP_CPU_REMOVE,
	MK_OVERLAY_OP_CPU_ADD,
	MK_OVERLAY_OP_DEVICE_REMOVE,
	MK_OVERLAY_OP_DEVICE_ADD,
	MK_OVERLAY_OP_IOMMU_ADD,
	MK_OVERLAY_OP_INSTANCE_REMOVE,
	MK_OVERLAY_OP_COUNT,
};

static const char * const mk_overlay_op_names[MK_OVERLAY_OP_COUNT] = {
	[MK_OVERLAY_OP_INSTANCE_CREATE]	= "instance-create",
	[MK_OVERLAY_OP_MEMORY_REMOVE]	= "memory-remove",
	[MK_OVERLAY_OP_MEMORY_ADD]	= "memory-add",
	[MK_OVERLAY_OP_CPU_REMOVE]	= "cpu-remove",
	[MK_OVERLAY_OP_CPU_ADD]		= "cpu-add",
	[MK_OVERLAY_OP_DEVICE_REMOVE]	= "device-remove",
	[MK_OVERLAY_OP_DEVICE_ADD]	= "device-add",
	[MK_OVERLAY_OP_IOMMU_ADD]	= "iommu-add",
	[MK_OVERLAY_OP_INSTANCE_REMOVE]	= "instance-remove",
};

/* The pool takes its memory back last, as a baseline gives it first */
static const u8 mk_overlay_pool_order[MK_OVERLAY_OP_COUNT] = {
	MK_OVERLAY_OP_INSTANCE_CREATE,
	MK_OVERLAY_OP_CPU_REMOVE,
	MK_OVERLAY_OP_DEVICE_REMOVE,
	MK_OVERLAY_OP_MEMORY_REMOVE,
	MK_OVERLAY_OP_MEMORY_ADD,
	MK_OVERLAY_OP_CPU_ADD,
	MK_OVERLAY_OP_DEVICE_ADD,
	MK_OVERLAY_OP_IOMMU_ADD,
	MK_OVERLAY_OP_INSTANCE_REMOVE,
};

static int mk_overlay_run_op(struct mk_overlay_tx *tx, const void *fdt,
			     int overlay_node,
			     const struct mk_overlay_target *target,
			     enum mk_overlay_op op)
{
	int op_node;

	op_node = fdt_subnode_offset(fdt, overlay_node, mk_overlay_op_names[op]);
	if (op_node < 0)
		return 0;

	switch (op) {
	case MK_OVERLAY_OP_INSTANCE_CREATE:
		return mk_overlay_op_instance_create(tx, fdt, op_node, target);
	case MK_OVERLAY_OP_MEMORY_REMOVE:
		return mk_overlay_op_memory(tx, fdt, op_node, target, false);
	case MK_OVERLAY_OP_MEMORY_ADD:
		return mk_overlay_op_memory(tx, fdt, op_node, target, true);
	case MK_OVERLAY_OP_CPU_REMOVE:
		return mk_overlay_op_cpu(tx, fdt, op_node, target, false);
	case MK_OVERLAY_OP_CPU_ADD:
		return mk_overlay_op_cpu(tx, fdt, op_node, target, true);
	case MK_OVERLAY_OP_DEVICE_REMOVE:
		return mk_overlay_op_device(tx, fdt, op_node, target, false);
	case MK_OVERLAY_OP_DEVICE_ADD:
		return mk_overlay_op_device(tx, fdt, op_node, target, true);
	case MK_OVERLAY_OP_IOMMU_ADD:
		return mk_overlay_op_iommu_add(tx, fdt, op_node, target);
	case MK_OVERLAY_OP_INSTANCE_REMOVE:
		return mk_overlay_op_instance_remove(tx, fdt, op_node, target);
	default:
		return -EINVAL;
	}
}

static int mk_overlay_walk_fragment(struct mk_overlay_tx *tx, const void *fdt,
				    int fragment)
{
	struct mk_overlay_target target;
	bool pool;
	int overlay_node, i, ret;

	ret = mk_overlay_resolve_target(tx, fdt, fragment, &target);
	if (ret)
		return ret;

	overlay_node = mk_overlay_fragment_overlay_node(tx, fdt, fragment,
							&target);
	if (overlay_node < 0)
		return -EINVAL;

	pool = target.kind == MK_OVERLAY_TARGET_POOL;

	for (i = 0; i < MK_OVERLAY_OP_COUNT; i++) {
		ret = mk_overlay_run_op(tx, fdt, overlay_node, &target,
					pool ? mk_overlay_pool_order[i] : i);
		if (ret)
			return ret;
	}

	return 0;
}

/**
 * mk_overlay_walk - Apply every fragment of a transaction
 *
 * Returns 0 on success, negative error code on failure.
 */
static int mk_overlay_walk(struct mk_overlay_tx *tx, const void *fdt)
{
	struct mk_overlay_fragment *frags;
	int i, nr, ret = 0;

	nr = mk_overlay_collect_fragments(fdt, &frags);
	if (nr < 0) {
		pr_err("Overlay tx%d: no usable fragment@N node: %d\n",
		       tx->id, nr);
		return nr;
	}

	for (i = 0; i < nr && !ret; i++)
		ret = mk_overlay_walk_fragment(tx, fdt, frags[i].node);

	kfree(frags);
	return ret;
}

/* Undo of instance-create: destroy what the transaction created */
/*
 * True while a journal other than @skip still records an effect of the
 * instance: destroying it would strand that record's effect with a
 * holder that no longer exists. Callers hold mk_overlay_mutex.
 */
static bool mk_journal_instance_referenced(const struct mk_journal_entry *skip,
					   int instance_id,
					   u64 instance_serial)
{
	struct mk_overlay_tx *tx;
	struct mk_journal_entry *e;

	list_for_each_entry(tx, &mk_overlay_tx_list, list)
		list_for_each_entry(e, &tx->journal, list) {
			if (e == skip || e->kind < MK_JOURNAL_INST_MEM_ADDED ||
			    e->kind > MK_JOURNAL_INST_DEV_REMOVED)
				continue;
			if (e->instance_id == instance_id &&
			    e->instance_serial == instance_serial)
				return true;
		}

	return false;
}

static int mk_journal_destroy_created_instance(struct mk_overlay_tx *tx,
					       struct mk_journal_entry *e)
{
	struct mk_instance *instance;
	int ret;

	instance = mk_instance_find(e->instance_id);
	if (!instance || instance->serial != e->instance_serial) {
		if (instance)
			mk_instance_put(instance);
		pr_warn("Rollback tx%d: instance '%s' is already gone\n",
			tx->id, e->name);
		return 0;
	}

	if (mk_journal_instance_referenced(e, instance->id, instance->serial)) {
		pr_warn("Rollback tx%d: instance '%s' is still in another transaction's records\n",
			tx->id, e->name);
		mk_instance_put(instance);
		return -EBUSY;
	}

	mutex_lock(&mk_instance_mutex);

	pr_info("Rollback tx%d: Removing instance '%s' (ID: %d)\n",
		tx->id, e->name, instance->id);
	ret = mk_instance_destroy(instance);
	mutex_unlock(&mk_instance_mutex);
	mk_instance_put(instance);

	return ret;
}

static bool mk_journal_instance_gone(struct mk_journal_entry *e)
{
	struct mk_instance *instance;
	bool gone;

	instance = mk_instance_find(e->instance_id);
	gone = !instance || instance->serial != e->instance_serial;
	if (instance)
		mk_instance_put(instance);

	return gone;
}

static int mk_journal_undo(struct mk_overlay_tx *tx,
			   struct mk_journal_entry *e)
{
	bool moved;

	switch (e->kind) {
	case MK_JOURNAL_POOL_MEM_ADDED:
		return mk_pool_mem_shrink(e->base, e->size, &moved);
	case MK_JOURNAL_POOL_MEM_REMOVED:
		return mk_pool_mem_grow_at(e->base, e->size, e->node);
	case MK_JOURNAL_POOL_CPU_ADDED:
		return mk_pool_cpu_remove(e->cpu, (u32)e->node, e->flags, &moved);
	case MK_JOURNAL_POOL_CPU_REMOVED:
		return mk_pool_cpu_add(e->cpu, &moved);
	case MK_JOURNAL_POOL_DEV_ADDED:
		return mk_pool_device_remove(e->domain, e->bus, e->devfn,
					     NULL, 0, &moved);
	case MK_JOURNAL_POOL_DEV_REMOVED:
		return mk_pool_device_add(e->domain, e->bus, e->devfn,
					  e->label, &moved);
	case MK_JOURNAL_INST_MEM_ADDED:
		return mk_send_mem_remove(e->instance_id, e->base >> PAGE_SHIFT,
					  e->size >> PAGE_SHIFT, &moved);
	case MK_JOURNAL_INST_MEM_REMOVED:
		return mk_send_mem_add(e->instance_id, e->base >> PAGE_SHIFT,
				       e->size >> PAGE_SHIFT, (u32)e->node,
				       e->mem_type, &moved);
	case MK_JOURNAL_INST_CPU_ADDED:
		return mk_send_cpu_remove(e->instance_id, e->cpu, &moved);
	case MK_JOURNAL_INST_CPU_REMOVED:
		return mk_send_cpu_add(e->instance_id, e->cpu, (u32)e->node,
				       e->flags, &moved);
	case MK_JOURNAL_INST_DEV_ADDED:
		return mk_send_device_remove(e->instance_id, e->domain,
					     e->bus, e->devfn, &moved);
	case MK_JOURNAL_INST_DEV_REMOVED:
		return mk_send_device_add(e->instance_id, e->domain, e->bus,
					  e->devfn, e->driver, e->flags,
					  &moved);
	case MK_JOURNAL_INSTANCE_CREATED:
		return mk_journal_destroy_created_instance(tx, e);
	case MK_JOURNAL_INSTANCE_REMOVED:
		/*
		 * Restoring a destroyed instance would need its whole
		 * configuration kept alive somewhere; user space re-creates
		 * it with a new overlay.
		 */
		pr_warn("Rollback tx%d: cannot restore removed instance '%s', "
			 "apply an instance-create overlay\n",
			tx->id, e->name);
		return 0;
	case MK_JOURNAL_IOMMU_CLAIMED:
		pr_warn("Rollback tx%d: cannot release IOMMU 0x%llx, no host is "
			"left to hand a unit back to\n",
			tx->id, e->base);
		return 0;
	}

	return -EINVAL;
}

static struct mk_holder mk_journal_who_holds(const struct mk_journal_entry *e)
{
	switch (e->kind) {
	case MK_JOURNAL_POOL_MEM_ADDED:
	case MK_JOURNAL_POOL_MEM_REMOVED:
	case MK_JOURNAL_INST_MEM_ADDED:
	case MK_JOURNAL_INST_MEM_REMOVED:
		return mk_who_holds_mem(e->base, e->size);
	case MK_JOURNAL_POOL_CPU_ADDED:
	case MK_JOURNAL_POOL_CPU_REMOVED:
	case MK_JOURNAL_INST_CPU_ADDED:
	case MK_JOURNAL_INST_CPU_REMOVED:
		return mk_who_holds_cpu(e->cpu);
	case MK_JOURNAL_POOL_DEV_ADDED:
	case MK_JOURNAL_POOL_DEV_REMOVED:
	case MK_JOURNAL_INST_DEV_ADDED:
	case MK_JOURNAL_INST_DEV_REMOVED:
		return mk_who_holds_dev(e->domain, e->bus, e->devfn);
	default:
		return mk_holder_self();
	}
}

/*
 * Undo one recorded effect. Three states tell what undoing means:
 * the resource is where the move left it (undo the move), where the
 * move found it (nothing of it is left to undo, whatever undid it),
 * or elsewhere - an effect no entry describes, the entry stays.
 */
static int mk_journal_revert_one(struct mk_overlay_tx *tx,
				 struct mk_journal_entry *e)
{
	struct mk_holder now;

	if (e->kind < MK_JOURNAL_POOL_MEM_REMOVED ||
	    e->kind > MK_JOURNAL_INST_DEV_REMOVED)
		return mk_journal_undo(tx, e);

	if (e->kind >= MK_JOURNAL_INST_MEM_ADDED &&
	    mk_journal_instance_gone(e)) {
		pr_warn("Rollback tx%d: instance %d is already gone\n",
			tx->id, e->instance_id);
		return 0;
	}

	now = mk_journal_who_holds(e);

	if (mk_holder_eq(&now, &e->from))
		return 0;

	if (!mk_holder_eq(&now, &e->to)) {
		pr_warn("Rollback tx%d: resource held by neither end of its "
			"recorded move, entry kept\n", tx->id);
		return -EBUSY;
	}

	return mk_journal_undo(tx, e);
}

/**
 * mk_journal_revert - Undo a transaction's still-recorded effects
 *
 * Walks the journal backwards and drops every entry as soon as its effect
 * is undone, so a revert that fails midway leaves only the un-reverted
 * entries behind and a retry never redoes an undo that already happened.
 * An empty journal, a transaction nothing of which is still in effect, is
 * undone without touching any resource.
 *
 * Returns 0 on success, negative error code on failure.
 */
static int mk_journal_revert(struct mk_overlay_tx *tx)
{
	struct mk_journal_entry *e, *tmp;
	int ret;

	list_for_each_entry_safe_reverse(e, tmp, &tx->journal, list) {
		ret = mk_journal_revert_one(tx, e);
		if (ret)
			return ret;

		list_del(&e->list);
		kfree(e);
	}

	return 0;
}

static int mk_overlay_create_tx_files(struct mk_overlay_tx *tx)
{
	struct kernfs_node *kn;
	int i;

	for (i = 0; i < ARRAY_SIZE(mk_overlay_tx_files); i++) {
		kn = __kernfs_create_file(tx->dir_kn, mk_overlay_tx_files[i].name,
					  0444, GLOBAL_ROOT_UID, GLOBAL_ROOT_GID,
					  0, &mk_overlay_tx_files[i].ops, tx,
					  NULL, NULL);
		if (IS_ERR(kn))
			return PTR_ERR(kn);
	}

	return 0;
}

static void mk_overlay_tx_free(struct mk_overlay_tx *tx)
{
	mk_journal_free(tx);
	kfree(tx->dtbo_data);
	kfree(tx);
}

static int mk_overlay_apply(const void *dtbo_data, size_t dtbo_size)
{
	struct mk_overlay_tx *tx;
	char tx_name[32];
	int ret;

	tx = kzalloc(sizeof(*tx), GFP_KERNEL);
	if (!tx)
		return -ENOMEM;

	tx->dtbo_data = kmemdup(dtbo_data, dtbo_size, GFP_KERNEL);
	if (!tx->dtbo_data) {
		kfree(tx);
		return -ENOMEM;
	}
	tx->dtbo_size = dtbo_size;
	tx->id = atomic_inc_return(&mk_overlay_next_id);
	INIT_LIST_HEAD(&tx->list);
	INIT_LIST_HEAD(&tx->journal);

	mk_overlay_parse_metadata(tx, dtbo_data);

	guard(mutex)(&mk_overlay_mutex);

	ret = mk_overlay_walk(tx, tx->dtbo_data);
	if (ret < 0) {
		int rret;

		pr_err("Overlay tx%d: not applied to %s: %d\n", tx->id,
		       tx->target_path, ret);
		rret = mk_journal_revert(tx);
		if (rret)
			pr_err("Rollback tx%d: %d effect(s) of the failed transaction "
			       "could not be reverted (%d); removing the directory retries\n",
			       tx->id, mk_journal_count(tx), rret);
		/* It still gets a directory, where the failure can be read */
		tx->status = MK_OVERLAY_TX_FAILED;
	} else {
		pr_info("Overlay tx%d: applied to %s\n", tx->id,
			tx->target_path);
		tx->status = MK_OVERLAY_TX_APPLIED;
	}

	snprintf(tx_name, sizeof(tx_name), "tx_%d", tx->id);
	tx->dir_kn = kernfs_create_dir(mk_overlay_root_kn, tx_name, 0755, tx);
	if (IS_ERR(tx->dir_kn)) {
		ret = PTR_ERR(tx->dir_kn);
		pr_err("Failed to create kernfs directory for transaction %d: %d\n",
		       tx->id, ret);
		if (mk_journal_revert(tx))
			pr_err("Rollback tx%d: %d effect(s) of the transaction could not "
			       "be reverted; the effects stay in place\n",
			       tx->id, mk_journal_count(tx));
		mk_overlay_tx_free(tx);
		return ret;
	}

	ret = mk_overlay_create_tx_files(tx);
	if (ret) {
		pr_err("Failed to create attribute files for transaction %d: %d\n",
		       tx->id, ret);
		kernfs_remove(tx->dir_kn);
		if (mk_journal_revert(tx))
			pr_err("Rollback tx%d: %d effect(s) of the transaction could not "
			       "be reverted; the effects stay in place\n",
			       tx->id, mk_journal_count(tx));
		mk_overlay_tx_free(tx);
		return ret;
	}

	kernfs_activate(tx->dir_kn);

	list_add_tail(&tx->list, &mk_overlay_tx_list);

	return 0;
}

/**
 * mk_overlay_new_write - Handle writes to /overlays/new
 *
 * User writes binary DTBO blob to this file to apply a new overlay.
 */
static ssize_t mk_overlay_new_write(struct kernfs_open_file *of, char *buf,
				     size_t nbytes, loff_t off)
{
	int ret;

	if (off != 0)
		return -EINVAL;

	if (nbytes == 0)
		return -EINVAL;

	ret = fdt_check_header(buf);
	if (ret != 0) {
		pr_err("Invalid overlay FDT header: %d\n", ret);
		return -EINVAL;
	}
	if (fdt_totalsize(buf) > nbytes) {
		pr_err("Overlay blob truncated: header says %u bytes, got %zu\n",
		       fdt_totalsize(buf), nbytes);
		return -EINVAL;
	}

	ret = mk_overlay_apply(buf, nbytes);
	if (ret < 0)
		return ret;

	return nbytes;
}

/*
 * Without atomic_write_len kernfs hands the handler one page per write,
 * and a large overlay would be parsed truncated and then rejected on the
 * next chunk for its non-zero offset.
 */
static const struct kernfs_ops mk_overlay_new_ops = {
	.write = mk_overlay_new_write,
	.atomic_write_len = MK_OVERLAY_MAX_SIZE,
};

/**
 * mk_overlay_rmdir - Roll a transaction back on rmdir of its directory
 * @kn: Directory the user is removing
 *
 * Called for every rmdir under /sys/fs/multikernel/; only the transaction
 * directories are removable, everything else keeps returning -EPERM.
 *
 * Only the effects recorded in the transaction journal are undone; a
 * transaction whose journal is empty, one that never took effect or one
 * already reverted, is just removed. A rollback that fails midway leaves
 * the remaining effects recorded and the transaction in place with status
 * "failed", so the user can see what happened and retry: the next removal
 * continues where the previous one stopped.
 */
int mk_overlay_rmdir(struct kernfs_node *kn)
{
	struct mk_overlay_tx *tx = kn->priv;
	struct kernfs_node *parent;
	bool is_tx;
	int ret;

	parent = kernfs_get_parent(kn);
	is_tx = parent && parent == mk_overlay_root_kn;
	kernfs_put(parent);

	if (!is_tx || !tx)
		return -EPERM;

	scoped_guard(mutex, &mk_overlay_mutex) {
		if (list_empty(&tx->list))
			return -ENOENT;

		ret = mk_journal_revert(tx);
		if (ret) {
			pr_err("Rollback tx%d: not rolled back: %d\n", tx->id,
			       ret);
			tx->status = MK_OVERLAY_TX_FAILED;
			return ret;
		}

		pr_info("Rollback tx%d: rolled back\n", tx->id);
		list_del_init(&tx->list);
	}

	/*
	 * Removes the directory this call runs from, which plain
	 * kernfs_remove() cannot do, and drains readers of the transaction's
	 * files before the transaction they point at goes away.
	 */
	kernfs_remove_self(kn);

	WARN_ON(!list_empty(&tx->journal));
	mk_overlay_tx_free(tx);

	return 0;
}

int mk_overlay_init(void)
{
	struct kernfs_node *kn;

	if (!mk_root_kn) {
		pr_err("Multikernel root kernfs node not available\n");
		return -ENODEV;
	}

	mk_overlay_root_kn = kernfs_create_dir(mk_root_kn, "overlays", 0755, NULL);
	if (IS_ERR(mk_overlay_root_kn)) {
		pr_err("Failed to create overlays directory: %ld\n",
		       PTR_ERR(mk_overlay_root_kn));
		return PTR_ERR(mk_overlay_root_kn);
	}

	kn = __kernfs_create_file(mk_overlay_root_kn, "new", 0200,
				  GLOBAL_ROOT_UID, GLOBAL_ROOT_GID, 0,
				  &mk_overlay_new_ops, NULL, NULL, NULL);
	if (IS_ERR(kn)) {
		pr_err("Failed to create overlays/new file: %ld\n", PTR_ERR(kn));
		kernfs_remove(mk_overlay_root_kn);
		return PTR_ERR(kn);
	}

	return 0;
}
