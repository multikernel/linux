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
#include <linux/irqchip/arm-gic-v3.h>
#include <linux/iommu.h>
#include <linux/irqdomain.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/platform_device.h>
#include <linux/property.h>
#include <linux/slab.h>

#include "internal.h"

#define MK_ITS_COMPATIBLE	"arm,gic-v3-its"
#define MK_SMMU_COMPATIBLE	"arm,smmu-v3"
#define MK_SMMU_DRIVER		"arm-smmu-v3"

struct mk_iommu_type {
	const char *compatible;
	bool (*claimed)(struct device_node *np);
	int (*claim)(struct device_node *np, u64 base, u64 size);
};

/* Its node is the fwnode of the domain of an ITS this kernel claimed */
static bool mk_its_claimed(struct device_node *np)
{
	return irq_find_matching_fwnode(of_fwnode_handle(np), DOMAIN_BUS_ANY);
}

static int mk_its_claim(struct device_node *np, u64 base, u64 size)
{
	return its_claim(of_fwnode_handle(np), base, size);
}

/*
 * The SMMUv3 driver finds a claimed one as it would at boot, and resets it
 * to a stream table of this kernel's.
 */
static bool mk_smmu_claimed(struct device_node *np)
{
	struct device *dev = bus_find_device_by_of_node(&platform_bus_type, np);

	put_device(dev);
	return dev;
}

static int mk_smmu_claim(struct device_node *np, u64 base, u64 size)
{
	struct resource res = DEFINE_RES_MEM(base, size);
	struct platform_device *pdev;
	int ret;

	pdev = platform_device_alloc(MK_SMMU_DRIVER, PLATFORM_DEVID_AUTO);
	if (!pdev)
		return -ENOMEM;
	device_set_node(&pdev->dev, of_fwnode_handle(of_node_get(np)));
	ret = platform_device_add_resources(pdev, &res, 1);
	if (!ret)
		ret = platform_device_add(pdev);
	if (ret) {
		platform_device_put(pdev);
		return ret;
	}
	if (!device_is_bound(&pdev->dev)) {
		platform_device_unregister(pdev);
		return -ENODEV;
	}
	return 0;
}

/* In the order to claim them: an SMMU maps the doorbells of the ITSes */
static const struct mk_iommu_type mk_iommu_types[] = {
	{ MK_ITS_COMPATIBLE, mk_its_claimed, mk_its_claim },
	{ MK_SMMU_COMPATIBLE, mk_smmu_claimed, mk_smmu_claim },
};

static const char * const mk_msi_maps[] = { "msi-map", "msi-map-mask", NULL };
static const char * const mk_iommu_maps[] = { "iommu-map", "iommu-map-mask", NULL };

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
 * Only the promoted host can have its PCI functions registered ahead of
 * their SMMUs. Order the consumers of each actual firmware supplier
 * before releasing the held drivers. Keep stateless links for the device
 * lifetime; device removal purges them. Undo only references added here.
 */
static int mk_order_dma_consumers(void)
{
	struct pci_dev *pdev = NULL;
	struct device_link **links;
	unsigned int n = 0, used = 0;
	int ret = 0;

	pci_lock_rescan_remove();
	for_each_pci_dev(pdev)
		n++;
	links = kcalloc(n, sizeof(*links), GFP_KERNEL);
	if (!links) {
		ret = -ENOMEM;
		goto out;
	}
	for_each_pci_dev(pdev) {
		struct device *dev = &pdev->dev;
		struct iommu_fwspec *spec;
		struct device *supplier;
		struct device_node *bus;

		if (!mk_iommu_behind(pdev, NULL) || pci_is_bridge(pdev))
			continue;
		bus = pci_find_host_bridge(pdev->bus)->dev.of_node;
		if (!of_property_present(bus, "iommu-map"))
			continue;
		spec = dev_iommu_fwspec_get(dev);
		if (!spec || !spec->num_ids || !spec->iommu_fwnode) {
			ret = -ENODEV;
			break;
		}
		supplier = bus_find_device_by_fwnode(&platform_bus_type,
						     spec->iommu_fwnode);
		if (!supplier || !device_is_bound(supplier) ||
		    !of_device_is_compatible(supplier->of_node, MK_SMMU_COMPATIBLE)) {
			put_device(supplier);
			ret = -ENODEV;
			break;
		}
		links[used] = device_link_add(dev, supplier, DL_FLAG_STATELESS);
		put_device(supplier);
		if (!links[used]) {
			ret = -EINVAL;
			break;
		}
		used++;
	}
	if (ret) {
		pci_dev_put(pdev);
		while (used)
			device_link_del(links[--used]);
	}
	kfree(links);
out:
	pci_unlock_rescan_remove();
	return ret;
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
	if (!ret)
		ret = mk_order_dma_consumers();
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

int mk_arch_msi_retarget(unsigned int irq, mk_phys_cpu_t phys_cpu, u32 vector, u32 *hwirq)
{
	int cpu = arch_cpu_from_physical_id(phys_cpu);
	int lpi;

	if (cpu < 0)
		return -EINVAL;
	lpi = its_irq_retarget(irq, cpu);
	if (lpi < 0)
		return lpi;
	*hwirq = lpi;
	return 0;
}
