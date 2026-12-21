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
 *       multikernel,functions = <rid count>, ...;
 *   };
 *
 * The functions are those behind the unit, by requester ID, which the
 * firmware told the host and nothing tells a spawn. A spawn passes on what
 * it was told unchanged, for a spawn that takes over from it.
 */

#define pr_fmt(fmt) "mk_dmar: " fmt

#include <linux/cleanup.h>
#include <linux/dmar.h>
#include <linux/init.h>
#include <linux/libfdt.h>
#include <linux/multikernel.h>
#include <linux/numa.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include <asm/multikernel.h>

#include "iommu.h"

#define MK_DMAR_COMPATIBLE	"multikernel,vtd"
#define MK_DMAR_FUNCTIONS	"multikernel,functions"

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
	struct device_node *told __free(device_node) =
		mk_iommu_told_at(MK_DMAR_COMPATIBLE, unit->base);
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

static int mk_dmar_emit_unit(void *fdt, const struct dmar_unit_desc *unit)
{
	fdt64_t reg[2] = { cpu_to_fdt64(unit->base), cpu_to_fdt64(unit->size) };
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
	return ret ? ret : fdt_end_node(fdt);
}

/* Describe the units inside the node of the units; a libfdt error code */
int mk_dmar_emit_units(void *fdt)
{
	struct dmar_unit_desc unit;
	int i, ret = 0;

	for (i = 0; !ret && !dmar_unit_get(i, &unit); i++)
		ret = mk_dmar_emit_unit(fdt, &unit);
	return ret;
}
