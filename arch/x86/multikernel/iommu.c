// SPDX-License-Identifier: GPL-2.0-only
/*
 * Taking over the host's IOMMUs, which user space describes in the host
 * tree: VT-d in dmar.c, AMD-Vi in amd_vi.c.
 *
 * The MSIs of the functions lent to a spawn stay in the host's remapping
 * units, which point them at the spawn's CPUs (kernel/multikernel/msi.c).
 */

#include <linux/amd-iommu.h>
#include <linux/dmar.h>
#include <linux/init.h>
#include <linux/multikernel.h>
#include <linux/pci.h>
#include <asm/irq_vectors.h>
#include <asm/irqdomain.h>
#include <asm/multikernel.h>

#include "iommu.h"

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

	if (!instance->may_fence)
		return 0;
	ret = mk_e820_emit_firmware_ram(fdt);
	return ret ? ret : mk_ioapic_emit(fdt);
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
