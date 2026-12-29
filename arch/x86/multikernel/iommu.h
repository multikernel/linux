/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ARCH_X86_MULTIKERNEL_IOMMU_H
#define _ARCH_X86_MULTIKERNEL_IOMMU_H

#include <linux/types.h>

struct mk_pci_held;
struct pci_dev;

struct mk_pci_held *mk_iommu_hold(bool (*behind)(struct pci_dev *pdev, void *arg), void *arg);
void mk_iommu_shutdown(void);

#ifdef CONFIG_DMAR_TABLE
int mk_dmar_claim(u64 base);
#else
static inline int mk_dmar_claim(u64 base)
{
	return -ENODEV;
}
#endif

#ifdef CONFIG_AMD_IOMMU
int mk_amd_vi_claim(u64 base);
#else
static inline int mk_amd_vi_claim(u64 base)
{
	return -ENODEV;
}
#endif

#endif /* _ARCH_X86_MULTIKERNEL_IOMMU_H */
