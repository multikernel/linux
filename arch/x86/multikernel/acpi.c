// SPDX-License-Identifier: GPL-2.0-only
/*
 * Starting ACPI in a spawn that fenced its host.
 *
 * A spawn boots without ACPI, as the firmware's tables describe the machine
 * and not the spawn. Once the host is gone the machine is the spawn's, and
 * it finds the hardware the way a kernel does at boot, with the same code:
 * see retain_initmem.
 */

#define pr_fmt(fmt) "mk_acpi: " fmt

#include <linux/acpi.h>
#include <linux/amd-iommu.h>
#include <linux/dmar.h>
#include <linux/init.h>
#include <linux/multikernel.h>
#include <linux/pci.h>
#include <linux/pci-acpi.h>

#include <acpi/acpi_io.h>
#include <asm/init.h>
#include <asm/io_apic.h>
#include <asm/iommu.h>
#include <asm/irq_remapping.h>
#include <asm/multikernel.h>
#include <asm/pci_x86.h>
#include <asm/x86_init.h>

static int __init mk_acpi_read_tables(void)
{
	int ret;

	acpi_permanent_mmap = true;
	acpi_disabled = 0;
	acpi_pci_disabled = 0;
	acpi_noirq = 0;

	ret = acpi_table_init();
	if (!ret)
		ret = acpi_parse_madt_irqs();
	if (ret) {
		disable_acpi();
		return ret;
	}
	/*
	 * The host was stopped without a shutdown, so its pins are unmasked,
	 * and go to CPUs and remapping entries that are about to change hands.
	 */
	clear_IO_APIC();

	/* For its quirks: the host ran ACPI on this firmware, listed or not */
	acpi_blacklisted();

	acpi_early_init();
	acpi_subsystem_init();
	return acpi_disabled ? -ENODEV : 0;
}

static void __init mk_acpi_detect_iommus(void)
{
	amd_iommu_detect();
	if (!iommu_detected && !dmar_table_init()) {
		pci_request_acs();
		x86_init.iommu.iommu_init = intel_iommu_init;
	}
}

/* As enable_IR_x2apic() does at boot, but the mode of the APICs is settled */
static int __init mk_acpi_remap_interrupts(void)
{
	if (irq_remapping_prepare())
		return 0;
	return irq_remapping_enable() < 0 ? -EIO : 0;
}

/*
 * The devices of the host still run, on its DMA addresses. Stop them while
 * its translation is in place: VT-d turns it off before it sets up its own.
 * Bridges only pass on what others do, and an IOMMU needs its MSIs.
 */
static void __init mk_acpi_stop_devices(void)
{
	struct pci_dev *dev = NULL;

	for_each_pci_dev(dev)
		if (dev->class >> 16 != PCI_BASE_CLASS_BRIDGE &&
		    dev->class >> 8 != PCI_CLASS_SYSTEM_IOMMU)
			pci_clear_master(dev);
}

static int __init mk_acpi_find_hardware(void)
{
	int ret;

	mk_pcifront_release();
	pci_multikernel_take_over();

	mk_acpi_detect_iommus();
	ret = mk_acpi_remap_interrupts();
	if (ret)
		return ret;
	setup_IO_APIC();

	pci_acpi_init();
	acpi_pci_init();
	ret = acpi_init();
	if (ret)
		return ret;
	mk_acpi_stop_devices();
	/* An IOMMU that is turned off is an error to it */
	x86_init.iommu.iommu_init();
	return 0;
}

void __ref mk_acpi_start(void)
{
	int ret;

	if (!retain_initmem) {
		pr_err("no retain_initmem, the hardware of the host is not taken over\n");
		return;
	}

	ret = mk_acpi_read_tables();
	if (!ret)
		ret = mk_acpi_find_hardware();
	if (ret)
		pr_err("the hardware of the host is not taken over: %d\n", ret);
}
