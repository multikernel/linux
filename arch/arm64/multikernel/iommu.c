// SPDX-License-Identifier: GPL-2.0
/*
 * Taking over the host's SMMUs and ITSes.
 *
 * User space describes them in the host tree, from the firmware's tables:
 *
 *   multikernel,host-tree {
 *       iommu@9050000 {
 *           compatible = "arm,smmu-v3";
 *           reg = <base size>;
 *           #iommu-cells = <1>;
 *           phandle = <...>;
 *       };
 *       msi-controller@8080000 {
 *           compatible = "arm,gic-v3-its";
 *           status = "reserved";
 *           reg = <base size>;
 *           msi-controller;
 *           #msi-cells = <1>;
 *           phandle = <...>;
 *       };
 *       pci@0 {
 *           linux,pci-domain = <0>;
 *           iommu-map = <rid &smmu sid count>, ...;
 *           msi-map = <rid &its devid count>, ...;
 *       };
 *   };
 *
 * An ITS is reserved as it has one command queue, which is the host's
 * until this kernel takes over. The maps are those of a host bridge in a
 * firmware's tree. On a takeover the buses of the domain get them, and the
 * PCI code finds the units and a function's IDs as it does at boot.
 */

#define pr_fmt(fmt) "mk_iommu: " fmt

#include <linux/cleanup.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include "internal.h"
#include "iommu.h"

#define MK_HOST_TREE_PATH	"/chosen/multikernel,host-tree"

struct mk_iommu_type {
	const char *compatible;
	bool (*claimed)(struct device_node *np);
	int (*claim)(struct device_node *np, u64 base, u64 size);
};

/* In the order to claim them: an SMMU maps the doorbells of the ITSes */
static const struct mk_iommu_type mk_iommu_types[] = {
	{ MK_ITS_COMPATIBLE, mk_its_claimed, mk_its_claim },
	{ MK_SMMU_COMPATIBLE, mk_smmu_claimed, mk_smmu_claim },
};

static const char * const mk_msi_maps[] = { "msi-map", "msi-map-mask", NULL };
static const char * const mk_iommu_maps[] = { "iommu-map", "iommu-map-mask", NULL };

/* The host tree's node of a PCI domain, or NULL */
static struct device_node *mk_host_pci_domain(u32 domain)
{
	struct device_node *tree __free(device_node) =
		of_find_node_by_path(MK_HOST_TREE_PATH);
	u32 nr;

	for_each_child_of_node_scoped(tree, np) {
		if (!of_property_read_u32(np, "linux,pci-domain", &nr) && nr == domain)
			return of_node_get(np);
	}
	return NULL;
}

static bool mk_iommu_behind(struct pci_dev *pdev, void *unused)
{
	struct device_node *np __free(device_node) =
		mk_host_pci_domain(pci_domain_nr(pdev->bus));

	return np;
}

static int mk_iommu_copy_map(struct of_changeset *cs, struct device_node *bus,
			     struct device_node *from, const char *name)
{
	int n = of_property_count_u32_elems(from, name), ret;
	u32 *cells;

	/* A bus has it since an earlier claim, or since it was made */
	if (n <= 0 || of_property_present(bus, name))
		return 0;
	cells = kmalloc_array(n, sizeof(*cells), GFP_KERNEL);
	if (!cells)
		return -ENOMEM;
	ret = of_property_read_u32_array(from, name, cells, n);
	if (!ret)
		ret = of_changeset_add_prop_u32_array(cs, bus, name, cells, n);
	kfree(cells);
	return ret;
}

static int mk_iommu_map_bus(struct of_changeset *cs, struct device_node *bus,
			    u32 domain, const char * const *names)
{
	struct device_node *from __free(device_node) = mk_host_pci_domain(domain);
	int ret = 0;

	for (; from && !ret && *names; names++)
		ret = mk_iommu_copy_map(cs, bus, from, *names);
	return ret;
}

/* A bus this kernel makes for functions of its fenced host */
int mk_arch_pci_bus_msi(struct of_changeset *cs, struct device_node *np, u32 domain)
{
	return mk_iommu_map_bus(cs, np, domain, mk_msi_maps);
}

static int mk_iommu_map_buses(void)
{
	struct pci_bus *bus = NULL;
	struct of_changeset cs;
	int ret = 0;

	of_changeset_init(&cs);
	while (!ret && (bus = pci_find_next_bus(bus))) {
		struct device_node *np = pci_find_host_bridge(bus)->dev.of_node;

		if (!np)
			continue;
		ret = mk_iommu_map_bus(&cs, np, pci_domain_nr(bus), mk_msi_maps);
		if (!ret)
			ret = mk_iommu_map_bus(&cs, np, pci_domain_nr(bus), mk_iommu_maps);
	}
	if (!ret)
		ret = of_changeset_apply(&cs);
	of_changeset_destroy(&cs);
	return ret;
}

static int mk_iommu_claim_unit(struct device_node *np, const struct mk_iommu_type *type)
{
	u64 reg[2];

	if (type->claimed(np))
		return 0;
	if (!np->phandle || of_property_read_u64_array(np, "reg", reg, ARRAY_SIZE(reg)))
		return -EINVAL;
	return type->claim(np, reg[0], reg[1]);
}

static int mk_iommu_claim_units(void)
{
	int i, ret;

	for (i = 0; i < ARRAY_SIZE(mk_iommu_types); i++) {
		for_each_compatible_node_scoped(np, NULL, mk_iommu_types[i].compatible) {
			ret = mk_iommu_claim_unit(np, &mk_iommu_types[i]);
			if (ret) {
				pr_err("%pOFP not taken over: %d\n", np, ret);
				return ret;
			}
		}
	}
	return 0;
}

/*
 * All units at once: a function's MSIs pass its SMMU on the way to its
 * ITS, so its driver works only when both have changed hands. The
 * functions behind them lose their drivers meanwhile, with whatever the
 * host mapped, and get them back with DMA and MSIs of this kernel's.
 */
static int mk_iommu_take_over(void)
{
	struct pci_dev *pdev = NULL;
	struct mk_pci_held *held;
	int ret;

	held = mk_pci_hold(mk_iommu_behind, NULL);
	if (IS_ERR(held))
		return PTR_ERR(held);
	ret = mk_iommu_map_buses();
	if (!ret)
		ret = mk_iommu_claim_units();
	if (!ret) {
		for_each_pci_dev(pdev)
			if (mk_iommu_behind(pdev, NULL))
				dev_set_msi_domain(&pdev->dev, pci_msi_get_device_domain(pdev));
	}
	mk_pci_unhold(held);
	return ret;
}

/*
 * The ITSes are the GIC's, and change hands with it as the host is fenced.
 * Behind an SMMU they wait for it: until user space has stopped the host's
 * DMA and claims the SMMU, it lets a function's MSIs through to the
 * doorbell the host mapped and to no other.
 */
void mk_iommu_promote(void)
{
	struct device_node *smmu __free(device_node) =
		of_find_compatible_node(NULL, NULL, MK_SMMU_COMPATIBLE);
	int ret;

	if (smmu)
		return;
	ret = mk_iommu_take_over();
	if (ret)
		pr_err("No MSIs without the host's ITSes: %d\n", ret);
}

/**
 * mk_arch_iommu_claim - Take over the SMMUs of the fenced host
 * @base: The register base of one of them
 *
 * Takes over all of them, and the ITSes behind them.
 *
 * Return: 0, -ENODEV if this kernel was not told of the SMMU, or another
 * negative errno
 */
int mk_arch_iommu_claim(u64 base)
{
	u64 reg;

	for_each_compatible_node_scoped(np, NULL, MK_SMMU_COMPATIBLE) {
		if (!of_property_read_u64(np, "reg", &reg) && reg == base)
			return mk_smmu_claimed(np) ? 0 : mk_iommu_take_over();
	}
	return -ENODEV;
}
