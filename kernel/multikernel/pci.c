// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * A PCI bus of this kernel as another kernel needs it to make the bus a
 * root bus of its own: the windows the bus decodes, and the ECAM window
 * through which it reaches the bus's config space once this kernel is
 * lost.
 */

#define pr_fmt(fmt) "mk_pci: " fmt

#include <linux/init.h>
#include <linux/msi.h>
#include <linux/of_address.h>
#include <linux/pci.h>
#include <linux/pci-ecam.h>
#include <linux/property.h>
#include <linux/sizes.h>
#include <linux/slab.h>

#include "internal.h"

static u32 mk_pci_window_flags(const struct resource *res)
{
	u32 hi;

	if (res->flags & IORESOURCE_IO)
		hi = 0x01000000;
	else if ((res->flags & IORESOURCE_MEM_64) || res->end > U32_MAX)
		hi = 0x03000000;
	else
		hi = 0x02000000;

	if (res->flags & IORESOURCE_PREFETCH)
		hi |= 0x40000000;

	return hi;
}

static void mk_pci_add_window(struct mk_pci_bus_desc *desc,
			      const struct resource *res, resource_size_t offset)
{
	u64 pci_addr = res->start - offset;
	u64 size = resource_size(res);
	u64 cpu_addr;
	__be32 *c;

	if (resource_type(res) != IORESOURCE_IO &&
	    resource_type(res) != IORESOURCE_MEM)
		return;
	if (!size || (res->flags & IORESOURCE_UNSET))
		return;
	if (desc->nr_ranges + 7 > ARRAY_SIZE(desc->ranges)) {
		pr_warn("A PCI bus has more than %d windows, rest not described\n",
			MK_PCI_BUS_MAX_WINDOWS);
		return;
	}

	/*
	 * Where I/O space is memory mapped, an I/O resource holds logical
	 * port numbers, not the CPU address of the window.
	 */
	cpu_addr = res->start;
	if (resource_type(res) == IORESOURCE_IO &&
	    pci_pio_to_address(res->start) != (phys_addr_t)OF_BAD_ADDR)
		cpu_addr = pci_pio_to_address(res->start);

	c = &desc->ranges[desc->nr_ranges];
	c[0] = cpu_to_be32(mk_pci_window_flags(res));
	c[1] = cpu_to_be32(upper_32_bits(pci_addr));
	c[2] = cpu_to_be32(lower_32_bits(pci_addr));
	c[3] = cpu_to_be32(upper_32_bits(cpu_addr));
	c[4] = cpu_to_be32(lower_32_bits(cpu_addr));
	c[5] = cpu_to_be32(upper_32_bits(size));
	c[6] = cpu_to_be32(lower_32_bits(size));
	desc->nr_ranges += 7;
}

/*
 * What @bus decodes: the windows of its host bridge for a root bus, of
 * the bridge above it otherwise. Either covers the BARs of every device
 * on it.
 */
static void mk_pci_bus_windows(struct pci_bus *bus, struct mk_pci_bus_desc *desc)
{
	struct resource_entry *entry;
	struct pci_bus_region region;
	struct resource *res;

	if (pci_is_root_bus(bus)) {
		resource_list_for_each_entry(entry,
					     &pci_find_host_bridge(bus)->windows)
			mk_pci_add_window(desc, entry->res, entry->offset);
		return;
	}

	pci_bus_for_each_resource(bus, res) {
		if (!res || !res->flags)
			continue;
		pcibios_resource_to_bus(bus, &region, res);
		mk_pci_add_window(desc, res, res->start - region.start);
	}
}

/* The 1MB window of @busnr in @res, which starts with bus @first, or 0 */
static u64 mk_pci_ecam_window(const struct resource *res, u64 first,
			      unsigned int busnr)
{
	u64 offset;

	if (busnr < first)
		return 0;

	offset = (busnr - first) << PCIE_ECAM_BUS_SHIFT;
	if (offset + SZ_1M > resource_size(res))
		return 0;

	return res->start + offset;
}

/*
 * Whether @root reaches config space as a spawn would after this kernel
 * is lost: ECAM's layout, reads of whole dwords and writes of any size,
 * with nothing filtered or emulated on the way.
 */
static bool mk_pci_plain_ecam(struct pci_bus *root)
{
	struct pci_config_window *cfg = root->sysdata;
	struct pci_ops *ops = root->ops;

	if (!IS_ENABLED(CONFIG_PCI_ECAM) || ops->map_bus != pci_ecam_map_bus)
		return false;

	return cfg->bus_shift == PCIE_ECAM_BUS_SHIFT &&
	       (ops->read == pci_generic_config_read ||
		ops->read == pci_generic_config_read32) &&
	       ops->write == pci_generic_config_write;
}

/*
 * The ECAM window of a bus, for a spawn kernel to reach it directly once
 * this kernel is lost.
 */
static u64 mk_pci_bus_ecam(struct pci_bus *bus)
{
	struct pci_bus *root = pci_find_host_bridge(bus)->bus;
	struct pci_config_window *cfg = root->sysdata;

	if (mk_pci_plain_ecam(root))
		return mk_pci_ecam_window(&cfg->res, cfg->busr.start,
					  bus->number);

	return mk_pcifront_bus_ecam(root) ?: mk_arch_pci_bus_ecam(bus);
}

/*
 * What firmware says of the host bridge, where pci_dma_configure() looks:
 * a device's own coherence is set only once a driver binds it.
 */
static bool mk_pci_bus_coherent(struct pci_bus *bus)
{
	struct device *dev = &pci_find_host_bridge(bus)->dev;

	if (dev->parent && dev_of_node(dev->parent))
		dev = dev->parent;
	return device_get_dma_attr(dev) == DEV_DMA_COHERENT;
}

/* Whether this kernel routes the MSIs of the functions it lends from @bus */
static bool mk_pci_bus_msi(struct pci_bus *bus)
{
	struct pci_dev *pdev;

	if (!IS_ENABLED(CONFIG_MULTIKERNEL_MSI))
		return false;
	list_for_each_entry(pdev, &bus->devices, bus_list) {
		if (msi_device_has_isolated_msi(&pdev->dev))
			return true;
	}
	return false;
}

/**
 * mk_pci_bus_describe - What a kernel needs to make @bus a root bus of its own
 * @bus: A bus of this kernel
 * @desc: Filled with the windows of @bus, its ECAM window, coherence and
 *	  MSI routing
 *
 * The same description goes into an instance's boot tree and into the
 * message that hands it a device on a bus it did not boot with.
 */
void mk_pci_bus_describe(struct pci_bus *bus, struct mk_pci_bus_desc *desc)
{
	memset(desc, 0, sizeof(*desc));
	desc->ecam = mk_pci_bus_ecam(bus);
	if (mk_pci_bus_coherent(bus))
		desc->flags |= MK_PCI_BUS_COHERENT;
	if (mk_pci_bus_msi(bus))
		desc->flags |= MK_PCI_BUS_MSI;
	mk_pci_bus_windows(bus, desc);
}

/**
 * mk_host_pci_domain - The IOMMU maps user space gave this kernel for a domain
 * @domain: PCI domain number
 *
 * Return: the domain's node in the host tree for the caller to put, or NULL
 */
struct device_node *mk_host_pci_domain(u32 domain)
{
	struct device_node *tree __free(device_node) =
		of_find_node_by_path("/chosen/multikernel,host-tree");
	u32 nr;

	for_each_child_of_node_scoped(tree, np) {
		if (!of_property_read_u32(np, "linux,pci-domain", &nr) && nr == domain)
			return of_node_get(np);
	}
	return NULL;
}

/**
 * mk_pci_hold - Stop the functions behind an IOMMU this kernel takes over
 * @behind: Whether a function is behind it
 * @arg: For @behind
 *
 * Each loses its driver, with its DMA and interrupts, and stops mastering
 * the bus, so that the IOMMU can change hands as at boot.
 *
 * Return: The functions that had a driver, for mk_pci_unhold(), or an
 * ERR_PTR()
 */
struct mk_pci_held *mk_pci_hold(bool (*behind)(struct pci_dev *pdev, void *arg), void *arg)
{
	struct pci_dev *pdev = NULL;
	struct mk_pci_held *held;
	unsigned int n = 0;

	for_each_pci_dev(pdev)
		n += behind(pdev, arg);
	held = kzalloc_flex(*held, pdevs, n);
	if (!held)
		return ERR_PTR(-ENOMEM);

	for_each_pci_dev(pdev) {
		if (!behind(pdev, arg))
			continue;
		if (pdev->dev.driver && held->nr < n) {
			device_release_driver(&pdev->dev);
			held->pdevs[held->nr++] = pci_dev_get(pdev);
		}
		pci_clear_master(pdev);
	}
	return held;
}

/**
 * mk_pci_unhold - Give the functions mk_pci_hold() stopped their drivers again
 * @held: As mk_pci_hold() returned it
 */
void mk_pci_unhold(struct mk_pci_held *held)
{
	unsigned int i;

	for (i = 0; i < held->nr; i++) {
		if (device_attach(&held->pdevs[i]->dev) <= 0)
			pci_warn(held->pdevs[i], "no driver after its IOMMU changed hands\n");
		pci_dev_put(held->pdevs[i]);
	}
	kfree(held);
}

/*
 * Runs at subsys_initcall, which reaches a spawn's buses before
 * device_initcall, where the drivers that register netdevs run, and
 * before x86's pci_subsys_init(), which links later, as its IRQ setup
 * and pcibios_init() want the root buses there.
 */
void __init mk_pci_init(void)
{
	int ret;

	ret = mk_pciback_init();
	if (ret)
		pr_err("No config space served to instances: %d\n", ret);

	ret = mk_lease_init();
	if (ret)
		pr_err("No PCI function can be lent: %d\n", ret);

	mk_pcifront_init();
}
