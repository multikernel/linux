// SPDX-License-Identifier: GPL-2.0
/*
 * The machine's SMMUv3s, for a spawn that takes them over (iommu.c).
 *
 * The SMMUv3 driver finds a claimed one as it would at boot, and resets it
 * to a stream table of this kernel's.
 */

#include <linux/device/driver.h>
#include <linux/dma-map-ops.h>
#include <linux/iommu.h>
#include <linux/libfdt.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/platform_device.h>
#include <linux/property.h>

#include "iommu.h"

#define MK_SMMU_DRIVER		"arm-smmu-v3"

struct mk_smmu_alias {
	const struct iommu_fwspec *fwspec;
	struct mk_id_map *map;
	unsigned int nr;
};

/* The firmware's description gave the function a StreamID per alias, in this order */
static int mk_smmu_add_alias(struct pci_dev *pdev, u16 rid, void *data)
{
	struct mk_smmu_alias *alias = data;

	if (alias->nr == alias->fwspec->num_ids)
		return 0;
	return mk_id_map_add(alias->map, pci_domain_nr(pdev->bus), rid,
			     alias->fwspec->ids[alias->nr++]);
}

static int mk_smmu_add_ids(const struct mk_iommu_unit *unit, struct pci_dev *pdev,
			   struct mk_id_map *map)
{
	struct mk_smmu_alias alias = {
		.fwspec = dev_iommu_fwspec_get(&pdev->dev),
		.map = map,
	};
	struct device *smmu = unit->data;

	if (!alias.fwspec || alias.fwspec->iommu_fwnode != dev_fwnode(smmu))
		return 0;
	return pci_for_each_dma_alias(pdev, mk_smmu_add_alias, &alias);
}

struct mk_smmu_emit {
	void *fdt;
	int index;
};

static int mk_smmu_emit(struct device *dev, void *data)
{
	struct mk_smmu_emit *emit = data;
	struct resource *res = platform_get_resource(to_platform_device(dev),
						     IORESOURCE_MEM, 0);
	struct mk_iommu_unit unit = {
		.compatible = MK_SMMU_COMPATIBLE,
		.base = res->start,
		.size = resource_size(res),
		.phandle = MK_SMMU_PHANDLE(emit->index++),
		.node = dev_to_node(dev),
		.map = MK_SMMU_MAP,
		.add_ids = mk_smmu_add_ids,
		.data = dev,
	};
	int ret = mk_iommu_emit_unit(emit->fdt, &unit);

	if (!ret)
		ret = fdt_property_u32(emit->fdt, "#iommu-cells", 1);
	if (!ret && dev_is_dma_coherent(dev))
		ret = fdt_property(emit->fdt, "dma-coherent", NULL, 0);
	return ret ? ret : fdt_end_node(emit->fdt);
}

int mk_smmu_emit_units(void *fdt)
{
	struct device_driver *drv = driver_find(MK_SMMU_DRIVER, &platform_bus_type);
	struct mk_smmu_emit emit = { .fdt = fdt };

	return drv ? driver_for_each_device(drv, NULL, &emit, mk_smmu_emit) : 0;
}

bool mk_smmu_claimed(struct device_node *np)
{
	struct device *dev = bus_find_device_by_of_node(&platform_bus_type, np);

	put_device(dev);
	return dev;
}

int mk_smmu_claim(struct device_node *np, u64 base, u64 size, int node)
{
	struct resource res = DEFINE_RES_MEM(base, size);
	struct platform_device *pdev;
	int ret;

	pdev = platform_device_alloc(MK_SMMU_DRIVER, PLATFORM_DEVID_AUTO);
	if (!pdev)
		return -ENOMEM;
	device_set_node(&pdev->dev, of_fwnode_handle(of_node_get(np)));
	set_dev_node(&pdev->dev, node);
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
