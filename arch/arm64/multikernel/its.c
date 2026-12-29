// SPDX-License-Identifier: GPL-2.0
/*
 * The machine's ITSes, for a spawn that takes them over (iommu.c), and the
 * MSIs they route for the functions this kernel lends.
 */

#include <linux/irqchip/arm-gic-v3.h>
#include <linux/irqdomain.h>
#include <linux/libfdt.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>

#include "iommu.h"

static int mk_its_add_ids(const struct mk_iommu_unit *unit, struct pci_dev *pdev,
			  struct mk_id_map *map)
{
	struct irq_domain *d = dev_get_msi_domain(&pdev->dev);

	if (its_msi_doorbell(d) != unit->base + GITS_TRANSLATER)
		return 0;
	return mk_id_map_add(map, pci_domain_nr(pdev->bus), pci_dev_id(pdev),
			     pci_msi_domain_get_msi_rid(d, pdev));
}

static int mk_its_emit(void *fdt, const struct its_unit_desc *its, int index)
{
	struct mk_iommu_unit unit = {
		.compatible = MK_ITS_COMPATIBLE,
		.base = its->base,
		.size = its->size,
		.phandle = MK_ITS_PHANDLE(index),
		.node = its->node,
		.map = MK_ITS_MAP,
		.add_ids = mk_its_add_ids,
	};
	int ret = mk_iommu_emit_unit(fdt, &unit);

	return ret ? ret : fdt_end_node(fdt);
}

int mk_its_emit_units(void *fdt)
{
	struct its_unit_desc its;
	int i, ret = 0;

	for (i = 0; !ret && !its_unit_get(i, &its); i++)
		ret = mk_its_emit(fdt, &its, i);
	return ret;
}

/* The unit node is the fwnode of the domain of an ITS this kernel claimed */
bool mk_its_claimed(struct device_node *np)
{
	return irq_find_matching_fwnode(of_fwnode_handle(np), DOMAIN_BUS_ANY);
}

int mk_its_claim(struct device_node *np, u64 base, u64 size, int node)
{
	return its_claim(of_fwnode_handle(np), base, size, node);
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
