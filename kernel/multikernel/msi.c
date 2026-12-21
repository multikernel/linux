// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * The MSIs of the PCI functions lent to instances, where this kernel's
 * interrupt remapping translates them.
 *
 * The unit that remaps a lent function's MSIs stays this kernel's, so its
 * entries are made here: as a lease starts, this kernel allocates the
 * function's vectors as any driver would, and the remapping code makes the
 * entries, with their source verification. It never requests them. The
 * instance picks the CPU and vector of each and has the entry point there
 * with MK_IO_MSI_ROUTE, whose reply is the message the function is to
 * write. The vectors go with the lease.
 *
 * Only the destination crosses kernels: the instance cannot have an entry
 * made, nor reach a function or a CPU that is not its own.
 */

#define pr_fmt(fmt) "mk_msi: " fmt

#include <linux/cleanup.h>
#include <linux/libfdt.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/pci.h>

#include "internal.h"

struct mk_msi_route_req {
	u64 cpu;		/* physical ID */
	u32 segment;
	u32 rid;
	u32 index;		/* of the function's vectors */
	u32 vector;		/* at @cpu, where the architecture has one */
};

struct mk_msi_route_reply {
	s32 status;
	u32 address_lo;
	u32 address_hi;
	u32 data;
	u32 hwirq;		/* what @cpu takes, where it is not @vector */
};

/* Host side */

static void mk_msi_lease_end(void *data)
{
	struct mk_lease *lease = data;

	pci_free_irq_vectors(lease->pdev);
	lease->msi_vectors = 0;
}

/**
 * mk_msi_lease_grant - Make the remapping entries of a function being lent
 * @lease: The lease, locked, as it starts
 *
 * All the vectors the function has, of MSI-X if it has it.
 *
 * Returns: 0 on success, or a negative error code
 */
int mk_msi_lease_grant(struct mk_lease *lease)
{
	struct pci_dev *pdev = lease->pdev;
	unsigned int flags = PCI_IRQ_MSIX;
	struct msi_msg msg;
	int n, ret;

	lockdep_assert_held(&lease->lock);

	if (!msi_device_has_isolated_msi(&pdev->dev))
		return 0;
	n = pci_msix_vec_count(pdev);
	if (n <= 0) {
		n = pci_msi_vec_count(pdev);
		flags = PCI_IRQ_MSI;
	}
	if (n <= 0)
		return 0;

	/* As pci_enable_device() would: the driver it had may have left it anywhere */
	ret = pci_set_power_state(pdev, PCI_D0);
	if (ret)
		return ret;
	n = pci_alloc_irq_vectors(pdev, n, n, flags);
	if (n < 0)
		return n;
	lease->msi_vectors = n;
	ret = devm_add_action_or_reset(&pdev->dev, mk_msi_lease_end, lease);
	if (ret)
		return ret;

	/* The lease domain has no MSI cookie, so the message names the doorbell itself */
	get_cached_msi_msg(pci_irq_vector(pdev, 0), &msg);
	return mk_lease_allow_msi(lease, (u64)msg.address_hi << 32 | msg.address_lo);
}

static int mk_msi_route_apply(struct mk_instance *from, const struct mk_msi_route_req *req,
			      struct mk_msi_route_reply *reply)
{
	struct pci_dev *pdev __free(pci_dev_put) =
		pci_get_domain_bus_and_slot(req->segment, PCI_BUS_NUM(req->rid),
					    req->rid & 0xff);
	struct mk_lease *lease;
	struct msi_msg msg;
	unsigned int irq;
	int ret = -EPERM;

	if (!pdev || !mk_cpu_set_contains(&from->res.cpus, req->cpu))
		return -EPERM;
	lease = mk_lease_lock(from, pdev);
	if (!lease)
		return -EPERM;

	if (req->index < lease->msi_vectors) {
		irq = pci_irq_vector(pdev, req->index);
		ret = mk_arch_msi_retarget(irq, req->cpu, req->vector, &reply->hwirq);
		if (!ret) {
			get_cached_msi_msg(irq, &msg);
			reply->address_lo = msg.address_lo;
			reply->address_hi = msg.address_hi;
			reply->data = msg.data;
		}
	}
	mk_lease_unlock(lease);
	return ret;
}

static void mk_msi_worker(struct mk_instance *from, u32 msg_type, u32 subtype,
			  u64 seq, void *payload, u32 payload_len, void *ctx)
{
	struct mk_msi_route_reply reply = {};

	if (subtype != MK_IO_MSI_ROUTE || payload_len < sizeof(struct mk_msi_route_req))
		return;

	reply.status = mk_msi_route_apply(from, payload, &reply);
	mk_reply(from, MK_MSG_IO, MK_IO_MSI_ROUTE, seq, &reply, sizeof(reply));
}

static bool mk_msi_remapped(void)
{
	struct pci_dev *pdev = NULL;

	for_each_pci_dev(pdev) {
		if (msi_device_has_isolated_msi(&pdev->dev)) {
			pci_dev_put(pdev);
			return true;
		}
	}
	return false;
}

/**
 * mk_msi_emit_node - Describe the MSI controller of an instance's functions
 * @fdt: The instance's tree, at its root
 *
 * Whether the instance has functions yet or not, as they may come later.
 *
 * Returns: 0, or a libfdt error code
 */
int mk_msi_emit_node(void *fdt)
{
	int ret;

	if (!mk_msi_remapped())
		return 0;
	ret = fdt_begin_node(fdt, "msi-controller");
	if (!ret)
		ret = fdt_property_string(fdt, "compatible", MK_MSI_COMPATIBLE);
	if (!ret)
		ret = fdt_property(fdt, "msi-controller", NULL, 0);
	if (!ret)
		ret = fdt_property_u32(fdt, "#msi-cells", 0);
	if (!ret)
		ret = fdt_property_u32(fdt, "phandle", MK_MSI_PHANDLE);
	return ret ? ret : fdt_end_node(fdt);
}

/* Spawn side */

/**
 * mk_msi_route - Have the host point a lent function's MSI at a CPU of mine
 * @pdev: The function
 * @index: Which of its vectors
 * @cpu: Physical ID of the CPU
 * @vector: Vector at @cpu, where the architecture has one
 * @msg: Where the message the function is to write goes
 * @hwirq: Where what @cpu takes goes, or NULL
 *
 * Context: Any; polls for the reply. Return: 0 or a negative errno.
 */
int mk_msi_route(struct pci_dev *pdev, u32 index, mk_phys_cpu_t cpu, u32 vector,
		 struct msi_msg *msg, u32 *hwirq)
{
	struct mk_msi_route_req req = {
		.cpu = cpu,
		.segment = pci_domain_nr(pdev->bus),
		.rid = pci_dev_id(pdev),
		.index = index,
		.vector = vector,
	};
	struct mk_msi_route_reply reply;
	struct mk_instance *host = mk_parent();
	int ret;

	if (!host || mk_host_fenced())
		return -ENODEV;
	ret = mk_request_poll(host, MK_MSG_IO, MK_IO_MSI_ROUTE, &req, sizeof(req),
			      &reply, sizeof(reply));
	if (ret)
		return ret;
	if (reply.status)
		return reply.status;

	msg->address_lo = reply.address_lo;
	msg->address_hi = reply.address_hi;
	msg->data = reply.data;
	if (hwirq)
		*hwirq = reply.hwirq;
	return 0;
}

static int __init mk_msi_init(void)
{
	return mk_register_msg_worker(MK_MSG_IO, NULL, mk_msi_worker, NULL);
}
fs_initcall(mk_msi_init);
