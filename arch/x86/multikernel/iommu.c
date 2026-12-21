// SPDX-License-Identifier: GPL-2.0-only
/*
 * The host's IOMMUs, as a spawn sees them:
 *
 *   /chosen/multikernel,iommus {
 *       #address-cells = <2>; #size-cells = <2>;
 *       iommu@fed90000 { ... };
 *   };
 *
 * A spawn that takes over from its host takes the units over. What a
 * unit's node says is the vendor's: VT-d in dmar.c.
 *
 * The MSIs of the functions lent to a spawn stay in the host's remapping
 * units, which point them at the spawn's CPUs (kernel/multikernel/msi.c).
 */

#include <linux/amd-iommu.h>
#include <linux/dmar.h>
#include <linux/init.h>
#include <linux/libfdt.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <asm/irq_vectors.h>
#include <asm/multikernel.h>

#include "iommu.h"

/* The unit of @compatible this kernel was told of after @prev, which is put */
struct device_node *mk_iommu_next_told(struct device_node *prev,
				       const char *compatible)
{
	struct device_node *units __free(device_node) =
		of_find_node_by_path(MK_IOMMUS_PATH);
	struct device_node *np = prev;

	while ((np = of_get_next_child(units, np))) {
		if (of_device_is_compatible(np, compatible))
			break;
	}
	return np;
}

/* The one at @base, for the caller to put */
struct device_node *mk_iommu_told_at(const char *compatible, u64 base)
{
	struct device_node *np;
	u64 reg;

	for_each_told_unit(np, compatible) {
		if (!of_property_read_u64(np, "reg", &reg) && reg == base)
			break;
	}
	return np;
}

/* A machine has units of one vendor */
static bool mk_iommu_vtd(void)
{
	struct dmar_unit_desc vtd;

	return !dmar_unit_get(0, &vtd);
}

int mk_arch_manifest_chosen(void *fdt, struct mk_instance *instance)
{
	int ret;

	if (instance->may_fence) {
		ret = mk_e820_emit_firmware_ram(fdt);
		if (ret)
			return ret;
	}
	if (!mk_iommu_vtd())
		return 0;
	ret = fdt_begin_node(fdt, "multikernel,iommus");
	if (!ret)
		ret = fdt_property_u32(fdt, "#address-cells", 2);
	if (!ret)
		ret = fdt_property_u32(fdt, "#size-cells", 2);
	if (!ret)
		ret = mk_dmar_emit_units(fdt);
	return ret ? ret : fdt_end_node(fdt);
}

int mk_arch_iommu_claim(u64 base)
{
	return intel_iommu_claim(base);
}

int mk_arch_msi_retarget(unsigned int irq, mk_phys_cpu_t cpu, u32 vector, u32 *hwirq)
{
	int ret;

	/* Or parked, as an interrupt is between activation and startup */
	if ((vector < FIRST_EXTERNAL_VECTOR || vector >= FIRST_SYSTEM_VECTOR) &&
	    vector != MANAGED_IRQ_SHUTDOWN_VECTOR)
		return -EINVAL;
	ret = intel_irq_remap_retarget(irq, cpu, vector);
	if (ret == -ENODEV)
		ret = amd_iommu_irq_retarget(irq, cpu, vector);
	return ret;
}
