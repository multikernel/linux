// SPDX-License-Identifier: GPL-2.0-only
/*
 * The host's VT-d units, as a spawn sees them under
 * /chosen/multikernel,iommus (iommu.c):
 *
 *   iommu@fed90000 {
 *       compatible = "multikernel,vtd";
 *       reg = <base size>;
 *       linux,pci-domain = <0>;
 *       numa-node-id = <0>;			if known
 *       multikernel,irte-block = <first count>;	if it remaps
 *       multikernel,functions = <rid count>, ...;
 *   };
 *
 * The functions are those behind the unit, by requester ID, which the
 * firmware told the host and nothing tells a spawn. A spawn passes on what
 * it was told unchanged.
 *
 * A unit has one interrupt remapping table, the host's, so the host lends
 * each spawn a block of it. The spawn composes its entries there; the host
 * checks and writes them (iommu.c).
 *
 * An entry names a function in its source verification, and is written only
 * while that function is leased to the spawn. It is part of the lease: when
 * the lease ends, the entries naming the function are cleared.
 *
 * What the unit verifies is the host's to say. A spawn does not have the
 * bridges above its functions, so it names a function by its own
 * requester ID, also where a bridge replaces that ID on the way up.
 */

#define pr_fmt(fmt) "mk_dmar: " fmt

#include <linux/cleanup.h>
#include <linux/dmar.h>
#include <linux/err.h>
#include <linux/init.h>
#include <linux/libfdt.h>
#include <linux/list.h>
#include <linux/multikernel.h>
#include <linux/numa.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>
#include <linux/spinlock.h>

#include <asm/multikernel.h>

#include "iommu.h"

#define MK_DMAR_COMPATIBLE	"multikernel,vtd"
#define MK_DMAR_FUNCTIONS	"multikernel,functions"
#define MK_DMAR_IRTE_BLOCK	"multikernel,irte-block"

/* 256 entries per spawn and unit, in an aligned block */
#define MK_IRTE_ORDER		8

/* The unit this kernel was told of after @prev, which is put */
static struct device_node *mk_dmar_next_told(struct device_node *prev)
{
	struct device_node *units __free(device_node) =
		of_find_node_by_path(MK_IOMMUS_PATH);
	struct device_node *np = prev;

	while ((np = of_get_next_child(units, np))) {
		if (of_device_is_compatible(np, MK_DMAR_COMPATIBLE))
			break;
	}
	return np;
}

#define for_each_told_unit(np) \
	for (np = mk_dmar_next_told(NULL); np; np = mk_dmar_next_told(np))

/* The unit at @base that this kernel was told of, for the caller to put */
static struct device_node *mk_dmar_told_at(u64 base)
{
	struct device_node *np;
	u64 reg;

	for_each_told_unit(np) {
		if (!of_property_read_u64(np, "reg", &reg) && reg == base)
			break;
	}
	return np;
}

/* Host side: the blocks of remapping entries lent to spawns */

struct mk_irte_block {
	struct list_head list;
	struct mk_instance *instance;
	u64 unit;
	u32 first;
	u32 count;
};

static LIST_HEAD(mk_irte_blocks);
static DEFINE_RAW_SPINLOCK(mk_irte_blocks_lock);

static struct mk_irte_block *mk_irte_find_block(struct mk_instance *instance, u64 unit)
{
	struct mk_irte_block *b;

	list_for_each_entry(b, &mk_irte_blocks, list) {
		if (b->instance == instance && b->unit == unit)
			return b;
	}
	return NULL;
}

/* A spawn spawned again keeps its blocks; its image lock serializes the starts */
static struct mk_irte_block *mk_irte_block_of(struct mk_instance *instance, u64 unit)
{
	struct mk_irte_block *b;
	u32 first;
	int ret;

	scoped_guard(raw_spinlock_irqsave, &mk_irte_blocks_lock) {
		b = mk_irte_find_block(instance, unit);
		if (b)
			return b;
	}
	ret = intel_irq_remap_reserve(unit, MK_IRTE_ORDER, &first);
	if (ret)
		return ERR_PTR(ret);
	b = kzalloc_obj(*b, GFP_KERNEL);
	if (!b) {
		intel_irq_remap_release(unit, first, MK_IRTE_ORDER);
		return ERR_PTR(-ENOMEM);
	}
	b->instance = mk_instance_get(instance);
	b->unit = unit;
	b->first = first;
	b->count = 1U << MK_IRTE_ORDER;
	scoped_guard(raw_spinlock_irqsave, &mk_irte_blocks_lock)
		list_add(&b->list, &mk_irte_blocks);
	return b;
}

/* Take back the entries lent to an instance that is being destroyed */
void mk_dmar_instance_destroy(struct mk_instance *instance)
{
	struct mk_irte_block *b, *n;
	LIST_HEAD(gone);

	scoped_guard(raw_spinlock_irqsave, &mk_irte_blocks_lock) {
		list_for_each_entry_safe(b, n, &mk_irte_blocks, list) {
			if (b->instance == instance)
				list_move(&b->list, &gone);
		}
	}
	list_for_each_entry_safe(b, n, &gone, list) {
		intel_irq_remap_release(b->unit, b->first, MK_IRTE_ORDER);
		mk_instance_put(b->instance);
		kfree(b);
	}
}

/* Host side: describing the units to a spawn */

/* One <rid count> of a unit's functions */
struct mk_dmar_range {
	u32 rid;
	u32 count;
};

static int mk_dmar_range_add(struct mk_dmar_range **map, int *n, u32 rid)
{
	struct mk_dmar_range *last = *n ? &(*map)[*n - 1] : NULL, *grown;

	if (last && last->rid + last->count == rid) {
		last->count++;
		return 0;
	}
	grown = krealloc_array(*map, *n + 1, sizeof(**map), GFP_KERNEL);
	if (!grown)
		return -ENOMEM;
	grown[(*n)++] = (struct mk_dmar_range){ rid, 1 };
	*map = grown;
	return 0;
}

/* A virtual function sits behind its physical function's unit, enabled or not yet */
static int mk_dmar_ranges(const struct dmar_unit_desc *unit,
			  struct mk_dmar_range **map, int *n)
{
	struct pci_dev *pdev = NULL;
	int i, ret = 0;
	u64 base;

	for_each_pci_dev(pdev) {
		if (pdev->is_virtfn || pci_domain_nr(pdev->bus) != unit->segment ||
		    dmar_device_unit(pdev, &base) || base != unit->base)
			continue;
		ret = mk_dmar_range_add(map, n, pci_dev_id(pdev));
		for (i = 0; !ret && i < pci_sriov_get_totalvfs(pdev); i++)
			ret = mk_dmar_range_add(map, n,
						PCI_DEVID(pci_iov_virtfn_bus(pdev, i),
							  pci_iov_virtfn_devfn(pdev, i)));
		if (ret) {
			pci_dev_put(pdev);
			break;
		}
	}
	return ret;
}

/* What this kernel was told itself it passes on; only the first kernel looks */
static int mk_dmar_emit_functions(void *fdt, const struct dmar_unit_desc *unit)
{
	struct device_node *told __free(device_node) = mk_dmar_told_at(unit->base);
	struct mk_dmar_range *map = NULL;
	const void *cells;
	fdt32_t *out;
	int n = 0, len, i, ret;

	cells = of_get_property(told, MK_DMAR_FUNCTIONS, &len);
	if (cells)
		return fdt_property(fdt, MK_DMAR_FUNCTIONS, cells, len);

	ret = mk_dmar_ranges(unit, &map, &n);
	if (!ret && n)
		ret = fdt_property_placeholder(fdt, MK_DMAR_FUNCTIONS,
					       2 * n * sizeof(*out), (void **)&out);
	for (i = 0; !ret && i < n; i++) {
		out[2 * i] = cpu_to_fdt32(map[i].rid);
		out[2 * i + 1] = cpu_to_fdt32(map[i].count);
	}
	kfree(map);
	return ret;
}

static int mk_dmar_emit_unit(void *fdt, struct mk_instance *instance,
			     const struct dmar_unit_desc *unit)
{
	fdt64_t reg[2] = { cpu_to_fdt64(unit->base), cpu_to_fdt64(unit->size) };
	struct mk_irte_block *b;
	char name[32];
	int ret;

	snprintf(name, sizeof(name), "iommu@%llx", unit->base);
	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = fdt_property_string(fdt, "compatible", MK_DMAR_COMPATIBLE);
	if (!ret)
		ret = fdt_property(fdt, "reg", reg, sizeof(reg));
	if (!ret)
		ret = fdt_property_u32(fdt, "linux,pci-domain", unit->segment);
	if (!ret && unit->node != NUMA_NO_NODE)
		ret = fdt_property_u32(fdt, "numa-node-id", unit->node);
	if (!ret)
		ret = mk_dmar_emit_functions(fdt, unit);
	if (ret)
		return ret;

	b = mk_irte_block_of(instance, unit->base);
	if (!IS_ERR(b)) {
		fdt32_t block[2] = { cpu_to_fdt32(b->first), cpu_to_fdt32(b->count) };

		ret = fdt_property(fdt, MK_DMAR_IRTE_BLOCK, block, sizeof(block));
	} else if (PTR_ERR(b) != -ENODEV) {
		pr_warn("instance %d: no remapping entries on %llx\n",
			instance->id, unit->base);
	}
	return ret ? ret : fdt_end_node(fdt);
}

/* Describe the units to @instance, inside the node of the units; a libfdt error code */
int mk_dmar_emit_units(void *fdt, struct mk_instance *instance)
{
	struct dmar_unit_desc unit;
	int i, ret = 0;

	for (i = 0; !ret && !dmar_unit_get(i, &unit); i++)
		ret = mk_dmar_emit_unit(fdt, instance, &unit);
	return ret;
}

/* Host side: the entries of a leased function */

struct mk_irte_lent {
	struct mk_instance *instance;
	u64 source;
};

static void mk_irte_unlend(void *data)
{
	struct mk_irte_lent *lent = data;
	struct mk_irte_block *b;

	scoped_guard(raw_spinlock_irqsave, &mk_irte_blocks_lock) {
		list_for_each_entry(b, &mk_irte_blocks, list) {
			if (b->instance == lent->instance)
				intel_irq_remap_clear_source(b->unit, b->first, b->count,
							     lent->source);
		}
	}
	mk_instance_put(lent->instance);
	kfree(lent);
}

/* The entries naming @pdev are cleared when its lease ends */
int mk_dmar_lease_grant(struct mk_instance *instance, struct pci_dev *pdev)
{
	struct mk_irte_lent *lent;

	if (!intel_irq_remap_units(NULL, 0))
		return 0;
	lent = kzalloc_obj(*lent, GFP_KERNEL);
	if (!lent)
		return -ENOMEM;
	lent->instance = mk_instance_get(instance);
	lent->source = intel_irq_remap_msi_source(pdev);
	return devm_add_action_or_reset(&pdev->dev, mk_irte_unlend, lent);
}

/* Under the lock, so the block cannot be released and reused meanwhile */
static int mk_irte_apply(struct mk_instance *instance, const struct mk_irte_payload *req)
{
	struct mk_irte_block *b;

	guard(raw_spinlock_irqsave)(&mk_irte_blocks_lock);
	b = mk_irte_find_block(instance, req->unit);
	if (!b || req->mask > MK_IRTE_ORDER || req->index < b->first ||
	    req->index + (1U << req->mask) > b->first + b->count)
		return -EPERM;
	return intel_irq_remap_write(req->unit, req->index, req->mask, req->low,
				     req->high);
}

/* Only for a function leased to @instance, at its own CPUs, and while the lease holds */
int mk_dmar_irte_apply(struct mk_instance *instance,
		       const struct mk_irte_payload *req)
{
	struct mk_lease *lease = NULL;
	struct pci_dev *pdev;
	u32 apicid;
	int ret = -EPERM;

	if (!req->low && !req->high)
		return mk_irte_apply(instance, req);
	if (intel_irq_remap_msi_dest(req->low, &apicid) ||
	    !mk_cpu_set_contains(instance->cpus, apicid))
		return -EPERM;

	pdev = intel_irq_remap_msi_device(req->unit, req->high);
	if (pdev)
		lease = mk_lease_lock(instance, pdev);
	/* An alias is the instance's only if nothing but its group passes for it */
	if (lease && intel_irq_remap_msi_source_grouped(pdev)) {
		struct mk_irte_payload entry = *req;

		entry.high = intel_irq_remap_msi_source(pdev);
		ret = mk_irte_apply(instance, &entry);
	}
	if (lease)
		mk_lease_unlock(lease);
	pci_dev_put(pdev);
	return ret;
}

/* Spawn side, for the VT-d driver */

static int mk_dmar_unit(int i, struct dmar_unit_desc *desc)
{
	struct device_node *np;
	u32 segment = 0, node;
	int ret;

	for_each_told_unit(np) {
		if (!i--)
			break;
	}
	if (!np)
		return -ENOENT;
	ret = of_property_read_u64_index(np, "reg", 0, &desc->base) ?:
	      of_property_read_u64_index(np, "reg", 1, &desc->size);
	of_property_read_u32(np, "linux,pci-domain", &segment);
	desc->segment = segment;
	desc->node = of_property_read_u32(np, "numa-node-id", &node) ? NUMA_NO_NODE : node;
	of_node_put(np);
	return ret ? -EINVAL : 0;
}

static bool mk_dmar_unit_has(struct device_node *np, struct pci_dev *pdev)
{
	int i, n = of_property_count_u32_elems(np, MK_DMAR_FUNCTIONS);
	u32 segment = 0, rid, count;

	of_property_read_u32(np, "linux,pci-domain", &segment);
	if (segment != pci_domain_nr(pdev->bus))
		return false;

	for (i = 0; i + 1 < n; i += 2) {
		of_property_read_u32_index(np, MK_DMAR_FUNCTIONS, i, &rid);
		of_property_read_u32_index(np, MK_DMAR_FUNCTIONS, i + 1, &count);
		if (pci_dev_id(pdev) >= rid && pci_dev_id(pdev) - rid < count)
			return true;
	}
	return false;
}

static int mk_dmar_device_unit(struct pci_dev *pdev, u64 *base)
{
	struct device_node *np;

	for_each_told_unit(np) {
		if (mk_dmar_unit_has(np, pdev) &&
		    !of_property_read_u64(np, "reg", base)) {
			of_node_put(np);
			return 0;
		}
	}
	return -ENODEV;
}

static int mk_irte_block(u64 unit, u32 *first, u32 *count)
{
	struct device_node *np __free(device_node) = mk_dmar_told_at(unit);

	if (!np ||
	    of_property_read_u32_index(np, MK_DMAR_IRTE_BLOCK, 0, first) ||
	    of_property_read_u32_index(np, MK_DMAR_IRTE_BLOCK, 1, count))
		return -ENODEV;
	return 0;
}

static const struct dmar_foreign_ops mk_dmar_foreign_ops = {
	.unit		= mk_dmar_unit,
	.device_unit	= mk_dmar_device_unit,
	.irte_block	= mk_irte_block,
	.irte_write	= mk_irte_write,
};

void __init mk_dmar_init(void)
{
	dmar_set_foreign_ops(&mk_dmar_foreign_ops);
}
