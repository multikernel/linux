// SPDX-License-Identifier: GPL-2.0-only
/*
 * Defaults for the optional part of the architecture interface, see
 * linux/multikernel.h. An architecture overrides the ones it has
 * something to do in.
 */

#include <linux/errno.h>
#include <linux/multikernel.h>

/* Every CPU firmware lets this kernel start is one it booted */
int __weak mk_arch_pool_discover(struct mk_cpu_set *found)
{
	return 0;
}

bool __weak mk_arch_cpu_unclaimed(mk_phys_cpu_t phys_cpu)
{
	return false;
}

/* Every CPU is alike */
unsigned int __weak mk_arch_cpu_kind(mk_phys_cpu_t phys_cpu)
{
	return 0;
}

bool __weak mk_arch_cpu_faulty(mk_phys_cpu_t phys_cpu)
{
	return false;
}

void __weak mk_arch_promote(void)
{
}

void __weak mk_arch_stop_in_changed(void)
{
}

int __weak mk_arch_manifest_chosen(void *fdt, struct mk_instance *instance)
{
	return 0;
}

int __weak mk_arch_pci_bus_msi(struct of_changeset *cs, struct device_node *np, u32 domain)
{
	return 0;
}

int __weak mk_arch_iommu_claim(u64 base)
{
	return -EOPNOTSUPP;
}

int __weak mk_arch_msi_retarget(unsigned int irq, mk_phys_cpu_t cpu, u32 vector,
				u32 *hwirq)
{
	return -EOPNOTSUPP;
}

phys_addr_t __weak mk_arch_cpu_msi_doorbell(mk_phys_cpu_t phys_cpu)
{
	return 0;
}

u64 __weak mk_arch_pci_bus_ecam(struct pci_bus *bus)
{
	return 0;
}

int __weak mk_arch_pcifront_prepare(struct pci_host_bridge *bridge, int domain)
{
	return 0;
}
