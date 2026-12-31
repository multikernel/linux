// SPDX-License-Identifier: GPL-2.0-only
/*
 * multikernel.c - PCI of a multikernel spawn kernel
 *
 * The root buses come from the instance device tree and reach config
 * space through the kernel that lent their devices, both generic
 * (kernel/multikernel/pcifront.c). What is x86 about them is the
 * sysdata every x86 root bus carries, and that this kernel sets up no
 * config mechanism of its own: the 0xCF8 ports and ECAM are shared with
 * every other kernel on the machine. The raw accessors, which x86 code
 * uses by address, go through the host as well.
 *
 * A kernel that lends devices passes the MMCONFIG window of their buses
 * on, for when it is lost.
 */
#include <linux/pci.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/slab.h>
#include <linux/multikernel.h>

#include <asm/pci_x86.h>

u64 mk_arch_pci_bus_ecam(struct pci_bus *bus)
{
#ifdef CONFIG_PCI_MMCONFIG
	struct pci_mmcfg_region *cfg;

	cfg = pci_mmconfig_lookup(pci_domain_nr(bus), bus->number);
	if (cfg)
		return cfg->address + ((u64)bus->number << 20);
#endif
	return 0;
}

int mk_arch_pcifront_prepare(struct pci_host_bridge *bridge, int domain)
{
	struct pci_sysdata *sd = kzalloc_obj(*sd, GFP_KERNEL);

	if (!sd)
		return -ENOMEM;

	sd->node = NUMA_NO_NODE;
#ifdef CONFIG_PCI_DOMAINS
	sd->domain = domain;
#endif
	bridge->sysdata = sd;
	return 0;
}

static int pci_multikernel_read(unsigned int seg, unsigned int bus,
				unsigned int devfn, int reg, int len, u32 *val)
{
	return pcibios_err_to_errno(mk_pcifront_config(seg, bus, devfn, reg,
						       len, val, false));
}

static int pci_multikernel_write(unsigned int seg, unsigned int bus,
				 unsigned int devfn, int reg, int len, u32 val)
{
	return pcibios_err_to_errno(mk_pcifront_config(seg, bus, devfn, reg,
						       len, &val, true));
}

static const struct pci_raw_ops pci_multikernel_raw_ops = {
	.read = pci_multikernel_read,
	.write = pci_multikernel_write,
};

/* In place of the PCI BIOS and the direct mechanisms */
int __init pci_multikernel_arch_init(void)
{
	raw_pci_ops = &pci_multikernel_raw_ops;
	raw_pci_ext_ops = &pci_multikernel_raw_ops;
	return 0;
}

/*
 * Nothing raises INTx here: the IO-APIC and the 8259 are the host's. The
 * Interrupt Line register may name another device's IRQ, and an IRQ of 0
 * has some drivers run on without an interrupt.
 */
static int mk_pci_enable_irq(struct pci_dev *dev)
{
	u8 pin = 0;

	pci_read_config_byte(dev, PCI_INTERRUPT_PIN, &pin);
	if (pin)
		dev->irq = IRQ_NOTCONNECTED;
	return 0;
}

/*
 * The root buses are the tree's, created by the front end at an earlier
 * initcall, so never fall back to probing bus 0.
 */
int __init pci_multikernel_init(void)
{
	pcibios_enable_irq = mk_pci_enable_irq;
	pcibios_disable_irq = NULL;
	return 0;
}

/*
 * The host is gone: set config space up as pci_arch_init() does at boot,
 * except that ECAM comes up while there is no other access. With one, the
 * windows of a machine from before 2016 have to be in the E820 map, and a
 * spawn does not have the machine's.
 */
void __init pci_multikernel_take_over(void)
{
	int type;

	pci_probe |= PCI_PROBE_CONF1 | PCI_PROBE_MMCONF;
	type = pci_direct_probe();

	raw_pci_ops = NULL;
	raw_pci_ext_ops = NULL;
	pci_mmcfg_early_init();
	pci_direct_init(type);

	dmi_check_pciprobe();
	dmi_check_skip_isa_align();
}
