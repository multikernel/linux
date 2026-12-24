/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef _ARCH_X86_MULTIKERNEL_IOMMU_H
#define _ARCH_X86_MULTIKERNEL_IOMMU_H

#include <linux/types.h>

struct device_node;
struct mk_pci_held;
struct pci_dev;

#define MK_IOMMUS_PATH		"/chosen/multikernel,iommus"

/* The units this kernel was told of, those of one vendor */
struct device_node *mk_iommu_next_told(struct device_node *prev,
				       const char *compatible);
struct device_node *mk_iommu_told_at(const char *compatible, u64 base);

int mk_iommu_begin_unit(void *fdt, const char *compatible, u64 base, u64 size);
struct mk_pci_held *mk_iommu_hold(bool (*behind)(struct pci_dev *pdev, void *arg), void *arg);
void mk_iommu_shutdown(void);

#define for_each_told_unit(np, compatible)				\
	for (np = mk_iommu_next_told(NULL, compatible); np;		\
	     np = mk_iommu_next_told(np, compatible))

#ifdef CONFIG_DMAR_TABLE
bool mk_dmar_units(void);
int mk_dmar_emit_units(void *fdt);
int mk_dmar_claim(u64 base);
#else
static inline bool mk_dmar_units(void)
{
	return false;
}
static inline int mk_dmar_emit_units(void *fdt)
{
	return 0;
}
static inline int mk_dmar_claim(u64 base)
{
	return -ENODEV;
}
#endif

#ifdef CONFIG_AMD_IOMMU
bool mk_amd_vi_units(void);
int mk_amd_vi_emit(void *fdt);
int mk_amd_vi_claim(u64 base);
#else
static inline bool mk_amd_vi_units(void)
{
	return false;
}
static inline int mk_amd_vi_emit(void *fdt)
{
	return 0;
}
static inline int mk_amd_vi_claim(u64 base)
{
	return -ENODEV;
}
#endif

#endif /* _ARCH_X86_MULTIKERNEL_IOMMU_H */
