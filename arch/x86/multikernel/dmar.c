// SPDX-License-Identifier: GPL-2.0-only
/*
 * The host's VT-d units, as a spawn sees them under
 * /chosen/multikernel,iommus (iommu.c):
 *
 *   iommu@fed90000 {
 *       compatible = "multikernel,vtd";
 *       reg = <base size>;
 *       linux,pci-domain = <0>;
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
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include <asm/irqdomain.h>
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

/* As the VT-d driver finds it: a scope that holds the function or a bridge above it */
static bool mk_dmar_unit_has(struct dmar_drhd_unit *drhd, struct pci_dev *pdev)
{
	struct device *dev;
	int i;

	if (drhd->segment != pci_domain_nr(pdev->bus))
		return false;
	for (; pdev; pdev = pdev->bus->self) {
		for_each_active_dev_scope(drhd->devices, drhd->devices_cnt, i, dev) {
			if (dev == &pdev->dev)
				return true;
		}
	}
	return false;
}

/* The firmware lists the unit that takes the rest of a segment last */
static struct dmar_drhd_unit *mk_dmar_unit_of(struct pci_dev *pdev)
{
	struct dmar_drhd_unit *drhd;

	for_each_drhd_unit(drhd) {
		if (drhd->ignored || drhd->segment != pci_domain_nr(pdev->bus))
			continue;
		if (drhd->include_all || mk_dmar_unit_has(drhd, pdev))
			return drhd;
	}
	return NULL;
}

/* A virtual function sits behind its physical function's unit, enabled or not yet */
static int mk_dmar_ranges(struct dmar_drhd_unit *drhd, struct mk_dmar_range **map, int *n)
{
	struct pci_dev *pdev = NULL;
	int i, ret = 0;

	for_each_pci_dev(pdev) {
		if (pdev->is_virtfn || mk_dmar_unit_of(pdev) != drhd)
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
static int mk_dmar_emit_functions(void *fdt, struct dmar_drhd_unit *drhd)
{
	struct device_node *told __free(device_node) =
		mk_iommu_told_at(MK_DMAR_COMPATIBLE, drhd->reg_base_addr);
	struct mk_dmar_range *map = NULL;
	const void *cells;
	fdt32_t *out;
	int n = 0, len, i, ret;

	cells = of_get_property(told, MK_DMAR_FUNCTIONS, &len);
	if (cells)
		return fdt_property(fdt, MK_DMAR_FUNCTIONS, cells, len);

	ret = mk_dmar_ranges(drhd, &map, &n);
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

static int mk_dmar_emit_unit(void *fdt, struct dmar_drhd_unit *drhd)
{
	fdt64_t reg[2] = { cpu_to_fdt64(drhd->reg_base_addr), cpu_to_fdt64(drhd->reg_size) };
	char name[32];
	int ret;

	snprintf(name, sizeof(name), "iommu@%llx", drhd->reg_base_addr);
	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = fdt_property_string(fdt, "compatible", MK_DMAR_COMPATIBLE);
	if (!ret)
		ret = fdt_property(fdt, "reg", reg, sizeof(reg));
	if (!ret)
		ret = fdt_property_u32(fdt, "linux,pci-domain", drhd->segment);
	if (!ret)
		ret = mk_dmar_emit_functions(fdt, drhd);
	return ret ? ret : fdt_end_node(fdt);
}

bool mk_dmar_units(void)
{
	guard(rwsem_read)(&dmar_global_lock);
	return !list_empty(&dmar_drhd_units);
}

/* Describe the units inside the node of the units; a libfdt error code */
int mk_dmar_emit_units(void *fdt)
{
	struct dmar_drhd_unit *drhd;
	int ret = 0;

	guard(rwsem_read)(&dmar_global_lock);
	for_each_drhd_unit(drhd) {
		if (drhd->ignored)
			continue;
		ret = mk_dmar_emit_unit(fdt, drhd);
		if (ret)
			break;
	}
	return ret;
}

/* Spawn side: taking a unit over from a host that is gone */

struct mk_dmar_scope {
	struct acpi_dmar_device_scope scope;
	struct acpi_dmar_pci_path path;
} __packed;

static bool mk_dmar_behind(struct pci_dev *pdev, void *data)
{
	struct device_node *np = data;
	u32 segment, rid = pci_dev_id(pdev);
	const __be32 *cells;
	int len, i;

	if (of_property_read_u32(np, "linux,pci-domain", &segment) ||
	    segment != pci_domain_nr(pdev->bus))
		return false;
	cells = of_get_property(np, MK_DMAR_FUNCTIONS, &len);
	for (i = 0; cells && i + 2 <= len / sizeof(*cells); i += 2) {
		u32 first = be32_to_cpup(cells + i);

		if (rid >= first && rid - first < be32_to_cpup(cells + i + 1))
			return true;
	}
	return false;
}

/*
 * The unit as a DRHD with an endpoint scope for each of its functions,
 * which match where a spawn has them, alone on a root bus of their number.
 */
static struct acpi_dmar_hardware_unit *mk_dmar_drhd(struct device_node *np)
{
	struct acpi_dmar_hardware_unit *drhd;
	struct mk_dmar_scope *scope;
	const __be32 *cells;
	u32 segment, n = 0;
	u64 reg[2];
	size_t size;
	int len, i;

	if (of_property_read_u64_array(np, "reg", reg, 2) ||
	    of_property_read_u32(np, "linux,pci-domain", &segment) ||
	    reg[1] < SZ_4K || !is_power_of_2(reg[1]))
		return ERR_PTR(-EINVAL);

	cells = of_get_property(np, MK_DMAR_FUNCTIONS, &len);
	for (i = 0; cells && i + 2 <= len / sizeof(*cells); i += 2)
		n += be32_to_cpup(cells + i + 1);
	size = sizeof(*drhd) + n * sizeof(*scope);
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
	for (i = 0; cells && i + 2 <= len / sizeof(*cells); i += 2) {
		u32 rid = be32_to_cpup(cells + i), end = rid + be32_to_cpup(cells + i + 1);

		for (; rid < end; rid++, scope++) {
			scope->scope.entry_type = ACPI_DMAR_SCOPE_TYPE_ENDPOINT;
			scope->scope.length = sizeof(*scope);
			scope->scope.bus = PCI_BUS_NUM(rid);
			scope->path.device = PCI_SLOT(rid);
			scope->path.function = PCI_FUNC(rid);
		}
	}
	return drhd;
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
	struct device_node *np __free(device_node) = mk_iommu_told_at(MK_DMAR_COMPATIBLE, base);
	struct acpi_dmar_hardware_unit *drhd;
	struct pci_dev *pdev = NULL;
	struct mk_pci_held *held;
	int ret;

	if (!np)
		return -ENODEV;
	drhd = mk_dmar_drhd(np);
	if (IS_ERR(drhd))
		return PTR_ERR(drhd);

	held = mk_pci_hold(mk_dmar_behind, np);
	if (IS_ERR(held)) {
		ret = PTR_ERR(held);
		goto free;
	}
	/* The unit's remapping takes over from the default as it comes */
	for_each_pci_dev(pdev)
		if (mk_dmar_behind(pdev, np))
			dev_set_msi_domain(&pdev->dev, x86_pci_msi_default_domain);

	ret = dmar_hotplug_add_units(drhd, drhd->header.length);
	mk_pci_unhold(held);
free:
	kfree(drhd);
	return ret;
}
