// SPDX-License-Identifier: GPL-2.0-only
/*
 * The host's IOMMUs, as a spawn sees them:
 *
 *   /chosen/multikernel,iommus {
 *       #address-cells = <2>; #size-cells = <2>;
 *       iommu@fed90000 { ... };
 *   };
 *
 * for a spawn that takes over from its host. What a unit's node says is
 * the vendor's: VT-d in dmar.c, AMD-Vi in amd_vi.c.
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
#include <asm/irqdomain.h>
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

/* Begin the node of a unit, for the caller to complete and end */
int mk_iommu_begin_unit(void *fdt, const char *compatible, u64 base, u64 size)
{
	fdt64_t reg[2] = { cpu_to_fdt64(base), cpu_to_fdt64(size) };
	char name[32];
	int ret;

	snprintf(name, sizeof(name), "iommu@%llx", base);
	ret = fdt_begin_node(fdt, name);
	if (!ret)
		ret = fdt_property_string(fdt, "compatible", compatible);
	return ret ? ret : fdt_property(fdt, "reg", reg, sizeof(reg));
}

#ifdef CONFIG_PCI
/*
 * mk_pci_hold() for a unit about to start. The MSIs of the functions went
 * through the host so far, and its remapping takes over from the default.
 */
struct mk_pci_held *mk_iommu_hold(bool (*behind)(struct pci_dev *pdev, void *arg), void *arg)
{
	struct mk_pci_held *held = mk_pci_hold(behind, arg);
	struct pci_dev *pdev = NULL;

	if (IS_ERR(held))
		return held;
	for_each_pci_dev(pdev)
		if (behind(pdev, arg))
			dev_set_msi_domain(&pdev->dev, x86_pci_msi_default_domain);
	return held;
}
#endif

int mk_arch_manifest_chosen(void *fdt, struct mk_instance *instance)
{
	int ret;

	if (instance->may_fence) {
		ret = mk_e820_emit_firmware_ram(fdt);
		if (!ret)
			ret = mk_ioapic_emit(fdt);
		if (ret)
			return ret;
	}
	if (!mk_dmar_units() && !mk_amd_vi_units())
		return 0;
	ret = fdt_begin_node(fdt, "multikernel,iommus");
	if (!ret)
		ret = fdt_property_u32(fdt, "#address-cells", 2);
	if (!ret)
		ret = fdt_property_u32(fdt, "#size-cells", 2);
	if (!ret)
		ret = mk_dmar_emit_units(fdt);
	if (!ret)
		ret = mk_amd_vi_emit(fdt);
	return ret ? ret : fdt_end_node(fdt);
}

/* A machine has units of one vendor */
int mk_arch_iommu_claim(u64 base)
{
	int ret = mk_dmar_claim(base);

	return ret == -ENODEV ? mk_amd_vi_claim(base) : ret;
}

/* Those this kernel took over, if any */
void mk_iommu_shutdown(void)
{
	intel_iommu_shutdown();
	amd_iommu_shutdown();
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
