// SPDX-License-Identifier: GPL-2.0-only
/*
 * Taking over the host's VT-d units.
 *
 * User space describes them in the host tree:
 *
 *   multikernel,host-tree {
 *       iommu@fed90000 {
 *           compatible = "multikernel,vtd";
 *           reg = <base size>;
 *           #iommu-cells = <1>;
 *           phandle = <...>;
 *       };
 *       pci@0 {
 *           linux,pci-domain = <0>;
 *           iommu-map = <rid &unit rid count>, ...;
 *       };
 *   };
 *
 * The firmware's DMAR table names functions by the bridges above them,
 * which a spawn does not have, so the map has their requester IDs instead.
 */

#define pr_fmt(fmt) "mk_dmar: " fmt

#include <linux/cleanup.h>
#include <linux/dmar.h>
#include <linux/init.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include <asm/multikernel.h>

#include "iommu.h"

#define MK_DMAR_COMPATIBLE	"multikernel,vtd"

struct mk_dmar_scope {
	struct acpi_dmar_device_scope scope;
	struct acpi_dmar_pci_path path;
} __packed;

static bool mk_dmar_behind(struct pci_dev *pdev, void *unit)
{
	struct device_node *domain __free(device_node) =
		mk_host_pci_domain(pci_domain_nr(pdev->bus));
	struct device_node *np __free(device_node) = NULL;

	return domain && !of_map_id(domain, pci_dev_id(pdev), "iommu-map", NULL, &np, NULL) &&
	       np == unit;
}

/* The unit's ranges in the map of a domain, one after the other */
static const __be32 *mk_dmar_next_range(struct device_node *domain, struct device_node *unit,
					const __be32 *prev)
{
	int len;
	const __be32 *map = of_get_property(domain, "iommu-map", &len);
	const __be32 *end = map ? map + round_down(len / sizeof(*map), 4) : NULL;

	for (map = prev ? prev + 4 : map; map < end; map += 4) {
		if (be32_to_cpup(map + 1) == unit->phandle)
			return map;
	}
	return NULL;
}

/* A unit has functions of one domain */
static struct device_node *mk_dmar_domain(struct device_node *unit)
{
	for_each_child_of_node_scoped(unit->parent, np) {
		if (mk_dmar_next_range(np, unit, NULL))
			return of_node_get(np);
	}
	return NULL;
}

/*
 * The unit as a DRHD with an endpoint scope for each of its functions,
 * which match where a spawn has them, alone on a root bus of their number.
 */
static struct acpi_dmar_hardware_unit *mk_dmar_drhd(struct device_node *unit)
{
	struct device_node *domain __free(device_node) = mk_dmar_domain(unit);
	struct acpi_dmar_hardware_unit *drhd;
	const __be32 *range = NULL;
	struct mk_dmar_scope *scope;
	u32 segment, rid, end;
	size_t size;
	u64 reg[2];

	if (of_property_read_u64_array(unit, "reg", reg, 2) ||
	    of_property_read_u32(domain, "linux,pci-domain", &segment) ||
	    reg[1] < SZ_4K || !is_power_of_2(reg[1]))
		return ERR_PTR(-EINVAL);

	size = sizeof(*drhd);
	while ((range = mk_dmar_next_range(domain, unit, range)))
		size += (size_t)be32_to_cpup(range + 3) * sizeof(*scope);
	if (size > U16_MAX)
		return ERR_PTR(-E2BIG);

	drhd = kzalloc(size, GFP_KERNEL);
	if (!drhd)
		return ERR_PTR(-ENOMEM);
	drhd->header.type = ACPI_DMAR_TYPE_HARDWARE_UNIT;
	drhd->header.length = size;
	drhd->size = ilog2(reg[1]) - ilog2(SZ_4K);
	drhd->segment = segment;
	drhd->address = reg[0];

	scope = (void *)(drhd + 1);
	while ((range = mk_dmar_next_range(domain, unit, range))) {
		rid = be32_to_cpup(range);
		for (end = rid + be32_to_cpup(range + 3); rid < end; rid++, scope++) {
			scope->scope.entry_type = ACPI_DMAR_SCOPE_TYPE_ENDPOINT;
			scope->scope.length = sizeof(*scope);
			scope->scope.bus = PCI_BUS_NUM(rid);
			scope->path.device = PCI_SLOT(rid);
			scope->path.function = PCI_FUNC(rid);
		}
	}
	return drhd;
}

/* The unit at @base that this kernel was told of, for the caller to put */
static struct device_node *mk_dmar_unit_at(u64 base)
{
	u64 reg;

	for_each_compatible_node_scoped(np, NULL, MK_DMAR_COMPATIBLE) {
		if (!of_property_read_u64(np, "reg", &reg) && reg == base)
			return of_node_get(np);
	}
	return NULL;
}

/**
 * mk_dmar_claim - Take over a unit of the fenced host
 * @base: Its register base
 *
 * The functions behind it lose their drivers while it is hot added, and
 * their MSIs, routed through the host so far, go through its remapping.
 *
 * Return: 0, -ENODEV if this kernel was not told of the unit, or another
 * negative errno
 */
int mk_dmar_claim(u64 base)
{
	struct device_node *np __free(device_node) = mk_dmar_unit_at(base);
	struct acpi_dmar_hardware_unit *drhd;
	struct mk_pci_held *held;
	int ret;

	if (!np)
		return -ENODEV;
	drhd = mk_dmar_drhd(np);
	if (IS_ERR(drhd))
		return PTR_ERR(drhd);

	held = mk_iommu_hold(mk_dmar_behind, np);
	if (IS_ERR(held)) {
		ret = PTR_ERR(held);
		goto free;
	}
	ret = dmar_hotplug_add_units(drhd, drhd->header.length);
	mk_pci_unhold(held);
free:
	kfree(drhd);
	return ret;
}
