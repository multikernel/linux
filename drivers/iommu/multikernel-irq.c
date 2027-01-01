// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * Interrupt remapping of a multikernel spawn on x86. The units that remap
 * the MSIs of the spawn's PCI functions belong to its host, which made
 * their entries as it lent the functions. This domain sits above the
 * vector domain where a unit's would, and has the host point each entry at
 * the CPU and vector picked here.
 *
 * The host's side of that is mk_arch_msi_retarget().
 */

#define pr_fmt(fmt) "mk_irq: " fmt

#include <linux/amd-iommu.h>
#include <linux/dmar.h>
#include <linux/irq.h>
#include <linux/irqchip/irq-msi-lib.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include <asm/apic.h>
#include <asm/hw_irq.h>
#include <asm/io_apic.h>
#include <asm/irq_remapping.h>
#include <asm/irq_vectors.h>

#include "irq_remapping.h"

struct mk_irq {
	struct pci_dev *pdev;
	u32 index;
	struct msi_msg msg;
};

/* By APIC ID, which a destination in logical mode is not */
static int mk_irq_route(struct irq_data *d, struct msi_msg *msg)
{
	unsigned int cpu = cpumask_first(irq_data_get_effective_affinity_mask(d));
	struct mk_irq *irq = d->chip_data;

	return mk_msi_route(irq->pdev, irq->index, per_cpu(x86_cpu_to_apicid, cpu),
			    irqd_cfg(d)->vector, msg, NULL);
}

static int mk_irq_set_affinity(struct irq_data *d, const struct cpumask *mask, bool force)
{
	struct irq_data *parent = d->parent_data;
	struct msi_msg msg;
	int ret;

	ret = parent->chip->irq_set_affinity(parent, mask, force);
	if (ret < 0 || ret == IRQ_SET_MASK_OK_DONE)
		return ret;

	ret = mk_irq_route(d, &msg);
	if (ret) {
		vector_cancel_move(parent);
		return ret;
	}
	vector_schedule_cleanup(irqd_cfg(d));
	return IRQ_SET_MASK_OK_DONE;
}

static void mk_irq_compose_msi_msg(struct irq_data *d, struct msi_msg *msg)
{
	struct mk_irq *irq = d->chip_data;

	*msg = irq->msg;
}

static struct irq_chip mk_irq_chip = {
	.name			= "MK-IR",
	.irq_ack		= apic_ack_irq,
	.irq_set_affinity	= mk_irq_set_affinity,
	.irq_compose_msi_msg	= mk_irq_compose_msi_msg,
};

static int mk_irq_alloc(struct irq_domain *domain, unsigned int virq,
			unsigned int nr_irqs, void *arg)
{
	struct irq_alloc_info *info = arg;
	struct mk_irq *irq;
	int ret;

	if (nr_irqs != 1)
		return -EINVAL;

	irq = kzalloc_obj(*irq);
	if (!irq)
		return -ENOMEM;
	irq->pdev = to_pci_dev(msi_desc_to_dev(info->desc));
	irq->index = info->desc->msi_index;

	ret = irq_domain_alloc_irqs_parent(domain, virq, nr_irqs, arg);
	if (ret) {
		kfree(irq);
		return ret;
	}
	return irq_domain_set_hwirq_and_chip(domain, virq, virq, &mk_irq_chip, irq);
}

static void mk_irq_free(struct irq_domain *domain, unsigned int virq, unsigned int nr_irqs)
{
	kfree(irq_domain_get_irq_data(domain, virq)->chip_data);
	irq_domain_free_irqs_common(domain, virq, nr_irqs);
}

static int mk_irq_activate(struct irq_domain *domain, struct irq_data *d, bool reserve)
{
	struct mk_irq *irq = d->chip_data;

	return mk_irq_route(d, &irq->msg);
}

static const struct irq_domain_ops mk_irq_domain_ops = {
	.select		= msi_lib_irq_domain_select,
	.alloc		= mk_irq_alloc,
	.free		= mk_irq_free,
	.activate	= mk_irq_activate,
};

/* A vector is one entry of the host's, so multiple MSI is not offered */
static const struct msi_parent_ops mk_irq_msi_parent_ops = {
	.supported_flags	= X86_VECTOR_MSI_FLAGS_SUPPORTED,
	.bus_select_token	= DOMAIN_BUS_MK_MSI,
	.bus_select_mask	= MATCH_PCI_MSI,
	.prefix			= "MK-",
	.init_dev_msi_info	= msi_parent_init_dev_msi_info,
};

static struct device_node *mk_irq_node(void)
{
	return of_find_compatible_node(NULL, NULL, MK_MSI_COMPATIBLE);
}

static int __init mk_irq_init(void)
{
	struct device_node *np __free(device_node) = mk_irq_node();
	/* The host verifies the source of every entry it points */
	struct irq_domain_info info = {
		.fwnode		= of_fwnode_handle(np),
		.domain_flags	= IRQ_DOMAIN_FLAG_ISOLATED_MSI,
		.ops		= &mk_irq_domain_ops,
		.parent		= x86_vector_domain,
	};

	if (!np || !irq_remapping_enabled)
		return 0;
	if (!msi_create_parent_irq_domain(&info, &mk_irq_msi_parent_ops))
		return -ENOMEM;
	pr_info("MSIs routed by the host\n");
	return 0;
}
arch_initcall(mk_irq_init);

/*
 * With the host remapping the spawn's MSIs, the spawn may stay in the
 * x2APIC mode it was started in, whatever its APIC IDs.
 */
static int __init mk_irq_prepare(void)
{
	struct device_node *np __free(device_node) = mk_irq_node();

	if (!np || nr_ioapics)
		return -ENODEV;
	return 0;
}

static int __init mk_irq_enable(void)
{
	irq_remapping_enabled = 1;
	return x2apic_supported() ? IRQ_REMAP_X2APIC_MODE : IRQ_REMAP_XAPIC_MODE;
}

struct irq_remap_ops mk_irq_remap_ops = {
	.prepare	= mk_irq_prepare,
	.enable		= mk_irq_enable,
};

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
