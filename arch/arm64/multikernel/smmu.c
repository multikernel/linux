// SPDX-License-Identifier: GPL-2.0
/*
 * The SMMUv3s a spawn takes over (iommu.c).
 *
 * The SMMUv3 driver finds a claimed one as it would at boot, and resets it
 * to a stream table of this kernel's.
 */

#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/property.h>

#include "iommu.h"

#define MK_SMMU_DRIVER		"arm-smmu-v3"

bool mk_smmu_claimed(struct device_node *np)
{
	struct device *dev = bus_find_device_by_of_node(&platform_bus_type, np);

	put_device(dev);
	return dev;
}

int mk_smmu_claim(struct device_node *np, u64 base, u64 size)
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
