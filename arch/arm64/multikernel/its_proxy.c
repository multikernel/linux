// SPDX-License-Identifier: GPL-2.0
/*
 * MSIs for an instance's PCI devices, through the host's ITS.
 *
 * A GICv3 ITS has a single command queue, which belongs to the kernel
 * that booted the machine. An instance therefore cannot map the MSIs of
 * the devices it was given, and asks over the message ring instead:
 *
 *  - MK_IO_MSI_MAP names a device, an event and one of the instance's
 *    CPUs. The host programs the ITS behind the device and answers with
 *    the LPI that will arrive there and the doorbell to write the event
 *    to. The instance asks from process context and sleeps; the host works
 *    in a work item, because the ITS driver sleeps too.
 *  - MK_IO_MSI_MOVE moves a mapped event to another CPU. It comes from an
 *    interrupt chip callback, with the descriptor locked and possibly from
 *    a dying CPU inside stop_machine(), and that CPU may be turned off the
 *    moment the callback returns. So the instance waits for the answer by
 *    polling the ring, and the host moves the event right in its doorbell
 *    interrupt, which takes a cache of what MAP resolved: the PCI device
 *    cannot be looked up there.
 *
 * There is no unmap: what the host maps
 * for a device, its events and the doorbell window in the device's IOMMU
 * domain, is part of the instance's lease on the device and goes with it.
 *
 * Both ends live here. The ITS side of the host is its_foreign_*() in the
 * ITS driver, the interrupt domain of the instance is irq-gic-v3-its-mk.
 *
 * An instance that takes over from its host claims the host's ITSes and
 * becomes the one that maps: its own requests are then served right here,
 * as are those of the instances it spawns. Whatever the host had mapped for
 * it is mapped again at the same LPIs, so neither its devices nor its
 * interrupt descriptors notice.
 */

#define pr_fmt(fmt) "mk_its: " fmt

#include <linux/cleanup.h>
#include <linux/irqchip/arm-gic-v3.h>
#include <linux/irqdomain.h>
#include <linux/list.h>
#include <linux/msi.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/pci.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/workqueue.h>

#include "internal.h"

#define MK_MSI_MAP_TIMEOUT_MS	5000

/* MK_MSG_IO subtypes: MSI routing through the host */
#define MK_IO_MSI_MAP		(MK_MSG_IO + 5)	/* Route a device's MSI to one of my CPUs */
#define MK_IO_MSI_MOVE		(MK_MSG_IO + 7)	/* Move a routed MSI to another of my CPUs */

/*
 * A request, and the reply to it. @rid is the device as the instance sees
 * it on its PCI bus, @event the MSI data it will write.
 */
struct mk_io_msi_payload {
	u32 domain;             /* PCI domain */
	u32 rid;                /* bus << 8 | devfn */
	u32 event;
	u64 phys_cpu;           /* Target CPU, one of the sender's */
	u64 doorbell;           /* Reply to a MAP: address the device writes the event to */
	int result;             /* Reply: LPI INTID of a MAP, 0 of a MOVE, or -errno */
};

static struct pci_dev *mk_msi_pdev(u32 domain, u32 rid)
{
	return pci_get_domain_bus_and_slot(domain, PCI_BUS_NUM(rid), rid & 0xff);
}

/*
 * Host side
 */

struct mk_msi_work {
	struct work_struct work;
	struct mk_instance *instance;
	u64 seq;
	struct mk_io_msi_payload req;
};

/*
 * What a MAP resolved about a device, for the MOVEs that follow. The ITS
 * holds the device's events under the lease, which they end with.
 */
struct mk_msi_route {
	struct list_head list;
	struct mk_instance *instance;
	struct mk_lease *lease;
	u32 domain;
	u32 rid;
	struct irq_domain *msi_domain;
	u32 dev_id;
};

static LIST_HEAD(mk_msi_routes);
static DEFINE_RAW_SPINLOCK(mk_msi_routes_lock);

static struct mk_msi_route *mk_msi_find_route(struct mk_instance *instance,
					      u32 domain, u32 rid)
{
	struct mk_msi_route *route;

	list_for_each_entry(route, &mk_msi_routes, list) {
		if (route->instance == instance &&
		    route->domain == domain && route->rid == rid)
			return route;
	}
	return NULL;
}

static void mk_msi_drop_route(void *data)
{
	struct mk_msi_route *route = data;

	scoped_guard(raw_spinlock_irqsave, &mk_msi_routes_lock)
		list_del(&route->list);
	its_foreign_unmap(route->lease, route->msi_domain, route->dev_id);
	mk_instance_put(route->instance);
	kfree(route);
}

/*
 * At the first MAP of a device in a lease, before the ITS has anything of
 * it, so that whatever the ITS ends up holding goes with the lease.
 */
static int mk_msi_add_route(struct mk_instance *instance, struct pci_dev *pdev,
			    struct mk_lease *lease,
			    const struct mk_io_msi_payload *req,
			    struct irq_domain *msi_domain, u32 dev_id)
{
	struct mk_msi_route *route;

	route = kzalloc_obj(*route);
	if (!route)
		return -ENOMEM;
	route->instance = mk_instance_get(instance);
	route->lease = lease;
	route->domain = req->domain;
	route->rid = req->rid;
	route->msi_domain = msi_domain;
	route->dev_id = dev_id;

	scoped_guard(raw_spinlock_irqsave, &mk_msi_routes_lock)
		list_add(&route->list, &mk_msi_routes);

	return devm_add_action_or_reset(&pdev->dev, mk_msi_drop_route, route);
}

static u32 mk_msi_max_vectors(struct pci_dev *pdev)
{
	return max3(pci_msix_vec_count(pdev), pci_msi_vec_count(pdev), 1);
}

/*
 * The ITS behind a device, of possibly several, and its DeviceID there: as
 * the firmware says, through the device's MSI domain, unless this kernel
 * took the ITS over from its host and has only the host's word for it.
 */
void mk_msi_resolve(struct pci_dev *pdev, struct irq_domain **its, u32 *dev_id)
{
	if (!mk_its_lookup(pci_domain_nr(pdev->bus), pci_dev_id(pdev), its,
			   dev_id))
		return;
	*its = dev_get_msi_domain(&pdev->dev);
	*dev_id = pci_msi_domain_get_msi_rid(*its, pdev);
}

/* Only a device the instance holds a lease on, only a CPU it owns */
static int mk_msi_map_for(struct mk_instance *instance,
			  struct mk_io_msi_payload *req)
{
	struct irq_domain *msi_domain;
	phys_addr_t doorbell = 0;
	struct mk_lease *lease;
	struct pci_dev *pdev;
	bool first;
	int cpu, lpi, ret;
	u32 dev_id;

	if (!mk_cpu_set_contains(&instance->res.cpus, req->phys_cpu))
		return -EPERM;

	cpu = arch_cpu_from_physical_id(req->phys_cpu);
	if (cpu < 0)
		return -EINVAL;

	pdev = mk_msi_pdev(req->domain, req->rid);
	if (!pdev)
		return -ENODEV;

	/* Held across the mapping, so that nothing is mapped after the lease */
	lease = mk_lease_lock(instance, pdev);
	if (!lease) {
		ret = -EPERM;
		goto put;
	}

	mk_msi_resolve(pdev, &msi_domain, &dev_id);

	scoped_guard(raw_spinlock_irqsave, &mk_msi_routes_lock)
		first = !mk_msi_find_route(instance, req->domain, req->rid);
	if (first) {
		ret = mk_msi_add_route(instance, pdev, lease, req, msi_domain,
				       dev_id);
		if (ret)
			goto unlock;
	}

	lpi = its_foreign_map(lease, msi_domain, dev_id, req->event,
			      mk_msi_max_vectors(pdev), cpu, &doorbell);
	if (lpi < 0) {
		ret = lpi;
		goto unlock;
	}

	/* Before the reply, which the instance waits for to program the vector */
	ret = mk_lease_allow_msi(lease, doorbell) ?: lpi;
	req->doorbell = doorbell;

unlock:
	mk_lease_unlock(lease);
put:
	pci_dev_put(pdev);
	return ret;
}

static void mk_msi_map_work(struct work_struct *work)
{
	struct mk_msi_work *w = container_of(work, struct mk_msi_work, work);
	struct mk_io_msi_payload *req = &w->req;

	req->result = mk_msi_map_for(w->instance, req);
	if (req->result < 0)
		pr_err("Instance %d: no MSI for %04x:%02x:%02x.%x event %u: %d\n",
		       w->instance->id, req->domain, PCI_BUS_NUM(req->rid),
		       PCI_SLOT(req->rid), PCI_FUNC(req->rid), req->event,
		       req->result);

	mk_reply(w->instance, MK_MSG_IO, MK_IO_MSI_MAP, w->seq, req, sizeof(*req));
	mk_instance_put(w->instance);
	kfree(w);
}

/*
 * In the doorbell interrupt. The lock keeps the route: the end of the
 * lease takes it to unlink. Without a route the instance never mapped the
 * device, or no longer holds it.
 */
static void mk_msi_move(struct mk_instance *from, u64 seq,
			const struct mk_io_msi_payload *req)
{
	struct mk_io_msi_payload ack = *req;
	struct mk_msi_route *route;
	int cpu = arch_cpu_from_physical_id(req->phys_cpu);

	scoped_guard(raw_spinlock_irqsave, &mk_msi_routes_lock) {
		route = mk_msi_find_route(from, req->domain, req->rid);
		if (!route)
			ack.result = -ENOENT;
		else if (cpu < 0 || !mk_cpu_set_contains(&from->res.cpus, req->phys_cpu))
			ack.result = -EPERM;
		else
			ack.result = its_foreign_move(route->lease, route->msi_domain,
						      route->dev_id, req->event, cpu);
	}
	mk_reply(from, MK_MSG_IO, MK_IO_MSI_MOVE, seq, &ack, sizeof(ack));
}

/*
 * Instance side
 */

/* Ask the host, and take its reply in place of the request */
static int mk_msi_request(u32 subtype, struct mk_io_msi_payload *req, bool poll)
{
	struct mk_instance *host;
	int ret;

	/* A fenced host never answers */
	host = READ_ONCE(host_instance);
	if (!host || mk_host_fenced())
		return -ENODEV;

	if (poll)
		ret = mk_request_poll(host, MK_MSG_IO, subtype, req, sizeof(*req),
				      req, sizeof(*req));
	else
		ret = mk_request(host, MK_MSG_IO, subtype, req, sizeof(*req),
				 req, sizeof(*req), MK_MSI_MAP_TIMEOUT_MS);
	return ret ? ret : req->result;
}

/*
 * Every bus of an instance is one of pcifront's, and every MSI of it goes
 * through the proxy, the host picking the ITS behind each device at MAP
 * time. So the proxy is the MSI domain of each bridge pcifront creates,
 * at boot or later, rather than something the tree says bus by bus.
 */
int mk_arch_pcifront_prepare(struct pci_host_bridge *bridge, int domain)
{
	struct irq_domain *msi_domain = NULL;
	struct device_node *np;

	np = of_find_compatible_node(NULL, NULL, MK_ITS_PROXY_COMPATIBLE);
	if (np) {
		msi_domain = irq_find_matching_fwnode(of_fwnode_handle(np),
						      DOMAIN_BUS_PCI_MSI);
		of_node_put(np);
	}
	if (msi_domain)
		dev_set_msi_domain(&bridge->dev, msi_domain);
	return 0;
}

/*
 * Every event mapped for this kernel: by the host, or by this kernel once
 * it owns the ITS. The mutex orders mappings against a claim, the lock
 * guards the fields for moves, which may not sleep.
 */
struct mk_msi_mapping {
	struct list_head list;
	u32 domain;
	u32 rid;
	u32 event;
	u32 lpi;
	unsigned int cpu;
	struct irq_domain *its;		/* once this kernel owns the ITS */
	u32 dev_id;
};

static LIST_HEAD(mk_msi_mappings);
static DEFINE_MUTEX(mk_msi_mappings_mutex);
static DEFINE_RAW_SPINLOCK(mk_msi_mappings_lock);

/* What this kernel holds its own devices under in its ITS */
static char mk_msi_self;

static struct mk_msi_mapping *mk_msi_find_mapping(u32 domain, u32 rid, u32 event)
{
	struct mk_msi_mapping *m;

	list_for_each_entry(m, &mk_msi_mappings, list) {
		if (m->domain == domain && m->rid == rid && m->event == event)
			return m;
	}
	return NULL;
}

static int mk_msi_map_local(struct irq_domain *its, u32 dev_id, u32 domain,
			    u32 rid, u32 event, unsigned int cpu,
			    phys_addr_t *doorbell)
{
	struct pci_dev *pdev;
	int lpi;

	pdev = mk_msi_pdev(domain, rid);
	if (!pdev)
		return -ENODEV;
	lpi = its_foreign_map(&mk_msi_self, its, dev_id, event,
			      mk_msi_max_vectors(pdev), cpu, doorbell);
	pci_dev_put(pdev);
	return lpi;
}

static int mk_msi_map_remote(u32 domain, u32 rid, u32 event, u64 phys_cpu,
			     phys_addr_t *doorbell)
{
	struct mk_io_msi_payload req = {
		.domain = domain,
		.rid = rid,
		.event = event,
		.phys_cpu = phys_cpu,
	};
	int ret = mk_msi_request(MK_IO_MSI_MAP, &req, false);

	if (ret >= 0)
		*doorbell = req.doorbell;
	return ret;
}

/**
 * mk_msi_proxy_map - Have a device's MSI routed to a CPU
 * @domain: PCI domain of the device
 * @rid: bus << 8 | devfn
 * @event: MSI data the device will write
 * @phys_cpu: target, one of this kernel's CPUs
 * @doorbell: set to the address to write @event to
 *
 * Sleeps.
 *
 * Return: the interrupt number or a negative error code.
 */
int mk_msi_proxy_map(u32 domain, u32 rid, u32 event, u64 phys_cpu,
		     phys_addr_t *doorbell)
{
	int cpu = arch_cpu_from_physical_id(phys_cpu);
	struct irq_domain *its = NULL;
	struct mk_msi_mapping *m, *new;
	u32 dev_id = 0;
	int lpi;

	if (cpu < 0)
		return -EINVAL;
	new = kzalloc_obj(*new);
	if (!new)
		return -ENOMEM;

	guard(mutex)(&mk_msi_mappings_mutex);

	if (!mk_its_lookup(domain, rid, &its, &dev_id))
		lpi = mk_msi_map_local(its, dev_id, domain, rid, event, cpu,
				       doorbell);
	else
		lpi = mk_msi_map_remote(domain, rid, event, phys_cpu, doorbell);
	if (lpi < 0) {
		kfree(new);
		return lpi;
	}

	scoped_guard(raw_spinlock_irqsave, &mk_msi_mappings_lock) {
		m = mk_msi_find_mapping(domain, rid, event);
		if (!m) {
			m = new;
			new = NULL;
			m->domain = domain;
			m->rid = rid;
			m->event = event;
			list_add(&m->list, &mk_msi_mappings);
		}
		m->lpi = lpi;
		m->cpu = cpu;
		m->its = its;
		m->dev_id = dev_id;
	}
	kfree(new);
	return lpi;
}

/**
 * mk_msi_proxy_move - Have a routed MSI moved to another CPU
 * @domain: PCI domain of the device
 * @rid: bus << 8 | devfn
 * @event: event that mk_msi_proxy_map() has routed
 * @phys_cpu: new target, one of this kernel's CPUs
 *
 * Returns once it has moved, so the CPU it came from may go away. Any
 * context.
 *
 * Return: 0 or a negative error code.
 */
int mk_msi_proxy_move(u32 domain, u32 rid, u32 event, u64 phys_cpu)
{
	struct mk_io_msi_payload req = {
		.domain = domain,
		.rid = rid,
		.event = event,
		.phys_cpu = phys_cpu,
	};
	int cpu = arch_cpu_from_physical_id(phys_cpu);
	struct mk_msi_mapping *m;
	int ret;

	if (cpu < 0)
		return -EINVAL;

	scoped_guard(raw_spinlock_irqsave, &mk_msi_mappings_lock) {
		m = mk_msi_find_mapping(domain, rid, event);
		if (m && m->its) {
			ret = its_foreign_move(&mk_msi_self, m->its, m->dev_id,
					       event, cpu);
			if (!ret)
				m->cpu = cpu;
			return ret;
		}
	}

	ret = mk_msi_request(MK_IO_MSI_MOVE, &req, true);
	if (ret)
		return ret;

	guard(raw_spinlock_irqsave)(&mk_msi_mappings_lock);
	m = mk_msi_find_mapping(domain, rid, event);
	if (m)
		m->cpu = cpu;
	return 0;
}

/**
 * mk_msi_proxy_unmap - A device no longer has MSIs
 * @domain: PCI domain of the device
 * @rid: bus << 8 | devfn
 *
 * What this kernel mapped in its own ITS goes, so that the device can be
 * lent to an instance. What the host mapped stays the host's to drop.
 */
void mk_msi_proxy_unmap(u32 domain, u32 rid)
{
	struct mk_msi_mapping *m, *tmp;
	struct irq_domain *its = NULL;
	u32 dev_id = 0;

	guard(mutex)(&mk_msi_mappings_mutex);

	list_for_each_entry_safe(m, tmp, &mk_msi_mappings, list) {
		if (m->domain != domain || m->rid != rid || !m->its)
			continue;
		its = m->its;
		dev_id = m->dev_id;
		scoped_guard(raw_spinlock_irqsave, &mk_msi_mappings_lock)
			list_del(&m->list);
		kfree(m);
	}
	if (its)
		its_foreign_unmap(&mk_msi_self, its, dev_id);
}

/*
 * After a claim: map everything the host had mapped for this kernel, now
 * in the ITS this kernel owns, at the same LPIs and to the same CPUs.
 */
void mk_msi_proxy_rebind(void)
{
	struct irq_domain *its = NULL;
	struct mk_msi_mapping *m;
	struct pci_dev *pdev;
	u32 dev_id;
	int ret;

	guard(mutex)(&mk_msi_mappings_mutex);

	list_for_each_entry(m, &mk_msi_mappings, list) {
		if (m->its || mk_its_lookup(m->domain, m->rid, &its, &dev_id))
			continue;
		pdev = mk_msi_pdev(m->domain, m->rid);
		ret = pdev ? its_foreign_keep(&mk_msi_self, its, dev_id, m->event,
					      mk_msi_max_vectors(pdev), m->cpu,
					      m->lpi) : -ENODEV;
		pci_dev_put(pdev);
		if (ret) {
			pr_warn("%04x:%02x:%02x.%d: event %u lost LPI %u: %d\n",
				m->domain, PCI_BUS_NUM(m->rid), PCI_SLOT(m->rid),
				PCI_FUNC(m->rid), m->event, m->lpi, ret);
			continue;
		}
		scoped_guard(raw_spinlock_irqsave, &mk_msi_mappings_lock) {
			m->its = its;
			m->dev_id = dev_id;
		}
	}
}

static void mk_msi_msg_handler(struct mk_instance *from, u32 msg_type, u32 subtype,
			       u64 seq, void *payload, u32 payload_len, void *ctx)
{
	struct mk_io_msi_payload *p = payload;
	struct mk_msi_work *w;

	if (payload_len < sizeof(*p))
		return;

	switch (subtype) {
	case MK_IO_MSI_MAP:
		w = kzalloc_obj(*w, GFP_ATOMIC);
		if (!w)
			return;
		w->instance = mk_instance_get(from);
		w->seq = seq;
		w->req = *p;
		INIT_WORK(&w->work, mk_msi_map_work);
		schedule_work(&w->work);
		break;
	case MK_IO_MSI_MOVE:
		mk_msi_move(from, seq, p);
		break;
	}
}

static int __init mk_msi_proxy_init(void)
{
	return mk_register_msg_handler(MK_MSG_IO, mk_msi_msg_handler, NULL);
}
fs_initcall(mk_msi_proxy_init);
