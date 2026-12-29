// SPDX-License-Identifier: GPL-2.0
/*
 * The ITSes a spawn takes over (iommu.c), and the MSIs they route for the
 * functions this kernel lends.
 */

#include <linux/irqchip/arm-gic-v3.h>
#include <linux/irqdomain.h>
#include <linux/multikernel.h>
#include <linux/numa.h>
#include <linux/of.h>

#include "iommu.h"

/* Its node is the fwnode of the domain of an ITS this kernel claimed */
bool mk_its_claimed(struct device_node *np)
{
	return irq_find_matching_fwnode(of_fwnode_handle(np), DOMAIN_BUS_ANY);
}

int mk_its_claim(struct device_node *np, u64 base, u64 size)
{
	return its_claim(of_fwnode_handle(np), base, size, NUMA_NO_NODE);
}

int mk_arch_msi_retarget(unsigned int irq, mk_phys_cpu_t phys_cpu, u32 vector, u32 *hwirq)
{
	int cpu = arch_cpu_from_physical_id(phys_cpu);
	int lpi;

	if (cpu < 0)
		return -EINVAL;
	lpi = its_irq_retarget(irq, cpu);
	if (lpi < 0)
		return lpi;
	*hwirq = lpi;
	return 0;
}
