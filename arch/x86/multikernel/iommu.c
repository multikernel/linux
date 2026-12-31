// SPDX-License-Identifier: GPL-2.0-only
/*
 * The IOMMUs of the machine, as far as a spawn has to do with them.
 *
 * The MSIs of the functions lent to a spawn stay in the host's remapping
 * units, which point them at the spawn's CPUs (kernel/multikernel/msi.c).
 */

#include <linux/amd-iommu.h>
#include <linux/dmar.h>
#include <linux/init.h>
#include <linux/multikernel.h>
#include <asm/irq_vectors.h>
#include <asm/multikernel.h>

int mk_arch_manifest_chosen(void *fdt, struct mk_instance *instance)
{
	int ret;

	if (!instance->may_fence)
		return 0;
	ret = mk_e820_emit_firmware_ram(fdt);
	return ret ? ret : mk_ioapic_emit(fdt);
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
