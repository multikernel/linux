/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ARM64_MULTIKERNEL_IOMMU_H
#define _ARM64_MULTIKERNEL_IOMMU_H

#include <linux/errno.h>
#include <linux/kconfig.h>
#include <linux/types.h>

struct device_node;

#define MK_ITS_COMPATIBLE	"arm,gic-v3-its"
#define MK_SMMU_COMPATIBLE	"arm,smmu-v3"

bool mk_its_claimed(struct device_node *np);
int mk_its_claim(struct device_node *np, u64 base, u64 size);

#if IS_ENABLED(CONFIG_ARM_SMMU_V3)
bool mk_smmu_claimed(struct device_node *np);
int mk_smmu_claim(struct device_node *np, u64 base, u64 size);
#else
static inline bool mk_smmu_claimed(struct device_node *np)
{
	return false;
}

static inline int mk_smmu_claim(struct device_node *np, u64 base, u64 size)
{
	return -ENODEV;
}
#endif

#endif /* _ARM64_MULTIKERNEL_IOMMU_H */
