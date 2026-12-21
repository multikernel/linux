// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * MSIs of a multikernel spawn on a GICv3. The ITSes belong to the host,
 * which mapped the events of the spawn's PCI functions as it lent them,
 * and moves each to the CPU picked here, saying which LPI arrives.
 *
 * The redistributors of the spawn's CPUs run on the host's LPI tables, so
 * the host owns the configuration bytes too, and an LPI stays enabled from
 * the moment it is routed: masking is left to the function.
 */

#define pr_fmt(fmt) "mk_its: " fmt

#include <linux/irq.h>
#include <linux/irqchip/arm-gic-v3.h>
#include <linux/irqchip/irq-msi-lib.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/of_irq.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include <asm/smp_plat.h>

#include <dt-bindings/interrupt-controller/arm-gic.h>

struct mk_its_irq {
	struct pci_dev *pdev;
	u32 index;
	struct msi_msg msg;
};

static int mk_its_route(struct mk_its_irq *irq, unsigned int cpu, u32 *lpi)
{
	return mk_msi_route(irq->pdev, irq->index, cpu_logical_map(cpu), 0,
			    &irq->msg, lpi);
}

static void mk_its_nop(struct irq_data *d)
{
}

/* Done when this returns: the host has moved the event, pending or not */
static int mk_its_set_affinity(struct irq_data *d, const struct cpumask *mask, bool force)
{
	const struct cpumask *now = irq_data_get_effective_affinity_mask(d);
	unsigned int cpu;
	u32 lpi;
	int ret;

	cpu = cpumask_first_and_and(now, mask, cpu_online_mask);
	if (cpu < nr_cpu_ids)
		return IRQ_SET_MASK_OK_DONE;
	cpu = cpumask_first_and(mask, cpu_online_mask);
	if (cpu >= nr_cpu_ids)
		return -EINVAL;

	ret = mk_its_route(d->chip_data, cpu, &lpi);
	if (ret)
		return ret;
	irq_data_update_effective_affinity(d, cpumask_of(cpu));
	return IRQ_SET_MASK_OK_DONE;
}

static void mk_its_compose_msi_msg(struct irq_data *d, struct msi_msg *msg)
{
	struct mk_its_irq *irq = d->chip_data;

	*msg = irq->msg;
}

static struct irq_chip mk_its_chip = {
	.name			= "MK-ITS",
	.irq_mask		= mk_its_nop,
	.irq_unmask		= mk_its_nop,
	.irq_eoi		= irq_chip_eoi_parent,
	.irq_set_affinity	= mk_its_set_affinity,
	.irq_compose_msi_msg	= mk_its_compose_msi_msg,
};

static int mk_its_alloc_one(struct irq_domain *domain, unsigned int virq,
			    struct pci_dev *pdev, u32 index)
{
	struct irq_fwspec fwspec = {
		.fwnode = domain->parent->fwnode,
		.param_count = 3,
		.param = { GIC_IRQ_TYPE_LPI, 0, IRQ_TYPE_EDGE_RISING },
	};
	unsigned int cpu = cpumask_first(cpu_online_mask);
	struct mk_its_irq *irq;
	struct irq_data *d;
	u32 lpi;
	int ret;

	irq = kzalloc_obj(*irq);
	if (!irq)
		return -ENOMEM;
	irq->pdev = pdev;
	irq->index = index;

	ret = mk_its_route(irq, cpu, &lpi);
	if (!ret) {
		fwspec.param[1] = lpi;
		ret = irq_domain_alloc_irqs_parent(domain, virq, 1, &fwspec);
	}
	if (ret) {
		kfree(irq);
		return ret;
	}

	irq_domain_set_hwirq_and_chip(domain, virq, lpi, &mk_its_chip, irq);
	d = irq_get_irq_data(virq);
	irqd_set_single_target(d);
	irq_data_update_effective_affinity(d, cpumask_of(cpu));
	return 0;
}

/* The host keeps the event mapped until the lease ends */
static void mk_its_free(struct irq_domain *domain, unsigned int virq, unsigned int nr_irqs)
{
	unsigned int i;

	for (i = 0; i < nr_irqs; i++) {
		struct irq_data *d = irq_domain_get_irq_data(domain, virq + i);

		kfree(d->chip_data);
		irq_domain_reset_irq_data(d);
	}
	irq_domain_free_irqs_parent(domain, virq, nr_irqs);
}

static int mk_its_alloc(struct irq_domain *domain, unsigned int virq,
			unsigned int nr_irqs, void *args)
{
	msi_alloc_info_t *info = args;
	struct device *dev = msi_desc_to_dev(info->desc);
	unsigned int i;
	int ret;

	if (!dev_is_pci(dev))
		return -EINVAL;

	for (i = 0; i < nr_irqs; i++) {
		ret = mk_its_alloc_one(domain, virq + i, to_pci_dev(dev),
				       info->desc->msi_index + i);
		if (ret) {
			mk_its_free(domain, virq, i);
			return ret;
		}
	}
	return 0;
}

static const struct irq_domain_ops mk_its_domain_ops = {
	.select	= msi_lib_irq_domain_select,
	.alloc	= mk_its_alloc,
	.free	= mk_its_free,
};

/* An event is one entry of the host's, so multiple MSI is not offered */
static const struct msi_parent_ops mk_its_msi_parent_ops = {
	.supported_flags	= MSI_GENERIC_FLAGS_MASK | MSI_FLAG_PCI_MSIX,
	.required_flags		= MSI_FLAG_USE_DEF_DOM_OPS | MSI_FLAG_USE_DEF_CHIP_OPS,
	.chip_flags		= MSI_CHIP_FLAG_SET_EOI,
	.bus_select_token	= DOMAIN_BUS_NEXUS,
	.bus_select_mask	= MATCH_PCI_MSI,
	.prefix			= "MK-",
	.init_dev_msi_info	= msi_lib_init_dev_msi_info,
};

/* No "interrupt-controller" property, so of_irq_init() does not come by */
static int __init mk_its_init(void)
{
	struct device_node *np __free(device_node) =
		of_find_compatible_node(NULL, NULL, MK_MSI_COMPATIBLE);
	struct device_node *gic __free(device_node) = np ? of_irq_find_parent(np) : NULL;
	/* The host verifies the source of every event it routes */
	struct irq_domain_info info = {
		.fwnode		= of_fwnode_handle(np),
		.domain_flags	= IRQ_DOMAIN_FLAG_ISOLATED_MSI,
		.ops		= &mk_its_domain_ops,
		.parent		= gic ? irq_find_host(gic) : NULL,
	};

	if (!np)
		return 0;
	if (!info.parent)
		return -ENODEV;
	if (!msi_create_parent_irq_domain(&info, &mk_its_msi_parent_ops))
		return -ENOMEM;
	pr_info("MSIs routed by the host\n");
	return 0;
}
arch_initcall(mk_its_init);
