/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _ARM64_MULTIKERNEL_INTERNAL_H
#define _ARM64_MULTIKERNEL_INTERNAL_H

#include <linux/libfdt.h>
#include <linux/types.h>

struct kimage;
struct mk_instance;

/* GIC interrupt specifier cells, as in dt-bindings/interrupt-controller/arm-gic.h */
#define MK_GIC_PPI		1
#define MK_GIC_PHANDLE		1

int mk_dtb_add_arch_nodes(void *fdt, struct mk_instance *instance);

/*
 * The part of the machine every kernel drives for itself: PSCI, the arch
 * timer and the interrupt controller. Taken from whichever description
 * this kernel booted with.
 */
int mk_dtb_add_platform_of(void *fdt);
#ifdef CONFIG_ACPI
int mk_dtb_add_platform_acpi(void *fdt);
#else
static inline int mk_dtb_add_platform_acpi(void *fdt)
{
	return -FDT_ERR_NOTFOUND;
}
#endif

#ifdef CONFIG_MULTIKERNEL_ITS
void mk_iommu_promote(void);
#else
static inline void mk_iommu_promote(void)
{
}
#endif

/* Force halt through SDEI, where firmware has it */
#ifdef CONFIG_ARM_SDE_INTERFACE
int mk_dtb_add_sdei(void *fdt);
int mk_sdei_stop_cpu(struct mk_instance *instance, u64 mpidr);
#else
static inline int mk_dtb_add_sdei(void *fdt)
{
	return 0;
}

static inline int mk_sdei_stop_cpu(struct mk_instance *instance, u64 mpidr)
{
	return -ENODEV;
}
#endif

#endif /* _ARM64_MULTIKERNEL_INTERNAL_H */
