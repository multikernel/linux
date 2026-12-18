// SPDX-License-Identifier: GPL-2.0-only
/*
 * What a holder has: the pool, each instance and this kernel itself hold
 * CPUs, PCI functions, platform devices and memory, and a struct
 * mk_resources is the record of them for one holder.
 *
 * A move changes the records and nothing else. Offlining the CPU,
 * unbinding the driver or asking a running instance comes first and is
 * the caller's business, as is whether the resource suits its new holder.
 * Memory does not move this way: it is allocated, see pool.c and mem.c.
 *
 * A spawn keeps no list of the PCI functions free in its pool: its boot
 * tree is the record of them, so every PCI function here asks the tree
 * first.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/cleanup.h>
#include <linux/list.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include "internal.h"

/*
 * Makes each change of what a holder has atomic, and a reader's copy
 * consistent. It does not order the moves themselves: offlining a CPU or
 * asking a running instance to take one takes far longer than this lock
 * may be held, and those are serialised by mk_overlay_mutex.
 */
DEFINE_MUTEX(mk_resources_lock);

void mk_resources_init(struct mk_resources *res)
{
	memset(&res->cpus, 0, sizeof(res->cpus));
	INIT_LIST_HEAD(&res->pci_devices);
	INIT_LIST_HEAD(&res->platform_devices);
	INIT_LIST_HEAD(&res->memory);
}

/* Forget the devices; where they are bound is not changed */
static void mk_resources_free_devices(struct mk_resources *res)
{
	struct mk_platform_device *plat_dev, *plat_tmp;
	struct mk_pci_device *pci_dev, *pci_tmp;

	list_for_each_entry_safe(pci_dev, pci_tmp, &res->pci_devices, list) {
		list_del(&pci_dev->list);
		kfree(pci_dev);
	}
	list_for_each_entry_safe(plat_dev, plat_tmp, &res->platform_devices,
				 list) {
		list_del(&plat_dev->list);
		kfree(plat_dev);
	}
}

/* The memory is not this function's to give back */
void mk_resources_free(struct mk_resources *res)
{
	mk_resources_free_devices(res);
	kfree(res->cpus.ids);
	memset(&res->cpus, 0, sizeof(res->cpus));
}

static const char *mk_holder(const struct mk_resources *res)
{
	if (res == &mk_pool)
		return "the pool";
	return res == &mk_self->res ? "this kernel" : "the instance";
}

/**
 * mk_resources_read() - Run a callback on what a holder has
 * @res: the holder
 * @fn: callback, given @res and @data
 * @data: opaque argument passed to @fn
 *
 * Nothing of @res changes under @fn, which must not call back into this
 * file, nor allocate pool memory.
 *
 * Return: what @fn returned.
 */
int mk_resources_read(const struct mk_resources *res,
		      int (*fn)(const struct mk_resources *res, void *data),
		      void *data)
{
	guard(mutex)(&mk_resources_lock);
	return fn(res, data);
}

bool mk_cpus_held(const struct mk_resources *res, mk_phys_cpu_t cpu_id)
{
	guard(mutex)(&mk_resources_lock);
	return mk_cpu_set_contains(&res->cpus, cpu_id);
}

/**
 * mk_cpus_reserve() - Make room for CPUs about to move to a holder
 * @res: the holder
 * @nr: how many
 *
 * The pool's set is the record of which CPUs are parked, so a move into
 * it must not fail once a CPU has parked: reserve while it still runs.
 *
 * Return: 0 on success, -ENOMEM on failure.
 */
int mk_cpus_reserve(struct mk_resources *res, unsigned int nr)
{
	guard(mutex)(&mk_resources_lock);
	return mk_cpu_set_reserve(&res->cpus, nr);
}

/**
 * mk_cpus_snapshot() - Add every CPU of a holder to a set of the caller's
 * @res: the holder
 * @dst: set to add to
 *
 * Return: 0 on success, -ENOMEM on failure.
 */
int mk_cpus_snapshot(const struct mk_resources *res, struct mk_cpu_set *dst)
{
	guard(mutex)(&mk_resources_lock);
	return mk_cpu_set_add_all(dst, &res->cpus);
}

static int mk_cpu_ids_move(struct mk_resources *from, struct mk_resources *to,
			   const mk_phys_cpu_t *ids, unsigned int nr)
{
	bool held = true;
	unsigned int i;
	int ret;

	guard(mutex)(&mk_resources_lock);
	for (i = 0; from && i < nr; i++) {
		if (!mk_cpu_set_contains(&from->cpus, ids[i])) {
			pr_err("CPU %llu is not held by %s\n", ids[i],
			       mk_holder(from));
			held = false;
		}
	}
	if (!held)
		return -ENOENT;

	if (to) {
		ret = mk_cpu_set_reserve(&to->cpus, nr);
		if (ret)
			return ret;
		for (i = 0; i < nr; i++)
			mk_cpu_set_add(&to->cpus, ids[i]);
	}
	if (!from)
		return 0;

	/* Deleting from the set being walked would skip entries */
	if (ids == from->cpus.ids) {
		mk_cpu_set_clear(&from->cpus);
		return 0;
	}
	for (i = 0; i < nr; i++)
		mk_cpu_set_del(&from->cpus, ids[i]);
	return 0;
}

/**
 * mk_cpus_move() - Move CPUs from one holder to another
 * @from: holder they leave, NULL if they come from another kernel
 * @to: holder they join, NULL if they go to another kernel
 * @cpus: physical CPU IDs to move, which may be @from's own set
 *
 * All of them move or none does. They join @to in the order of @cpus.
 *
 * Return: 0 on success, -ENOENT if @from does not hold one of them, or
 * -ENOMEM.
 */
int mk_cpus_move(struct mk_resources *from, struct mk_resources *to,
		 const struct mk_cpu_set *cpus)
{
	if (mk_cpu_set_empty(cpus))
		return 0;
	return mk_cpu_ids_move(from, to, cpus->ids, cpus->nr);
}

/**
 * mk_cpus_move_one() - Move one CPU from one holder to another
 * @from: holder it leaves, NULL if it comes from another kernel
 * @to: holder it joins, NULL if it goes to another kernel
 * @cpu_id: physical CPU ID to move
 *
 * Return: 0 on success, -ENOENT if @from does not hold it, or -ENOMEM.
 */
int mk_cpus_move_one(struct mk_resources *from, struct mk_resources *to,
		     mk_phys_cpu_t cpu_id)
{
	return mk_cpu_ids_move(from, to, &cpu_id, 1);
}

static bool mk_pci_in_tree(const struct mk_resources *res)
{
	return res == &mk_pool && mk_parent();
}

static struct mk_pci_device *mk_pci_find(const struct list_head *devices,
					 u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *dev;

	list_for_each_entry(dev, devices, list) {
		if (dev->domain == domain && dev->bus == bus &&
		    dev->slot == PCI_SLOT(devfn) && dev->func == PCI_FUNC(devfn))
			return dev;
	}
	return NULL;
}

/* A request names the function it means by its IDs as well */
static struct mk_pci_device *mk_pci_find_req(const struct list_head *devices,
					     const struct mk_pci_request *req)
{
	struct mk_pci_device *dev;

	dev = mk_pci_find(devices, req->domain, req->bus, req->devfn);
	if (dev && dev->vendor == req->vendor && dev->device == req->device)
		return dev;
	return NULL;
}

void mk_pci_requests_free(struct list_head *requests)
{
	struct mk_pci_request *req, *tmp;

	list_for_each_entry_safe(req, tmp, requests, list) {
		list_del(&req->list);
		kfree(req);
	}
}

bool mk_pci_held(const struct mk_resources *res, u16 domain, u8 bus, u8 devfn)
{
	if (mk_pci_in_tree(res))
		return mk_of_pci_free(domain, bus, devfn);

	guard(mutex)(&mk_resources_lock);
	return mk_pci_find(&res->pci_devices, domain, bus, devfn) != NULL;
}

/**
 * mk_pci_label() - Copy the label of a PCI function a holder has
 * @res: the holder
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @label: Buffer left untouched when the function has no label
 * @size: Size of @label
 */
void mk_pci_label(const struct mk_resources *res, u16 domain, u8 bus, u8 devfn,
		  char *label, size_t size)
{
	struct mk_pci_device *dev;

	if (mk_pci_in_tree(res)) {
		mk_of_pci_label(domain, bus, devfn, label, size);
		return;
	}

	guard(mutex)(&mk_resources_lock);
	dev = mk_pci_find(&res->pci_devices, domain, bus, devfn);
	if (dev && dev->label[0])
		strscpy(label, dev->label, size);
}

/**
 * mk_pci_insert() - Record a PCI function this kernel let go of
 * @res: holder it joins
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @label: Name the function had in this kernel, NULL or "" for none
 *
 * This kernel keeps no record of the functions it drives, so one of them
 * does not move to a holder: it appears there.
 *
 * Return: 0 on success, -EEXIST if @res has it already, -ENODEV if the
 * function does not exist, -ENOMEM on allocation failure.
 */
int mk_pci_insert(struct mk_resources *res, u16 domain, u8 bus, u8 devfn,
		  const char *label)
{
	struct mk_pci_device *dev;
	struct pci_dev *pdev;

	if (mk_pci_held(res, domain, bus, devfn))
		return -EEXIST;

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (!pdev)
		return -ENODEV;

	dev = kzalloc_obj(*dev, GFP_KERNEL);
	if (!dev) {
		pci_dev_put(pdev);
		return -ENOMEM;
	}

	dev->domain = domain;
	dev->bus = bus;
	dev->slot = PCI_SLOT(devfn);
	dev->func = PCI_FUNC(devfn);
	dev->vendor = pdev->vendor;
	dev->device = pdev->device;
	if (label)
		strscpy(dev->label, label, sizeof(dev->label));
	pci_dev_put(pdev);

	guard(mutex)(&mk_resources_lock);
	list_add_tail(&dev->list, &res->pci_devices);
	return 0;
}

/**
 * mk_pci_erase() - Drop the record of a PCI function this kernel took
 * @res: holder it leaves
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Return: 0 on success, -ENOENT if @res has no record of it.
 */
int mk_pci_erase(struct mk_resources *res, u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *dev;

	guard(mutex)(&mk_resources_lock);
	dev = mk_pci_find(&res->pci_devices, domain, bus, devfn);
	if (!dev)
		return -ENOENT;

	list_del(&dev->list);
	kfree(dev);
	return 0;
}

static void mk_pci_not_held(const struct mk_resources *res, u16 domain, u8 bus,
			    u8 devfn)
{
	pr_err("PCI device %04x:%02x:%02x.%x is not held by %s\n", domain, bus,
	       PCI_SLOT(devfn), PCI_FUNC(devfn), mk_holder(res));
}

/* Out of the tree, which says so itself when a driver here has one */
static int mk_pci_move_from_tree(struct mk_resources *to,
				 const struct list_head *requested)
{
	struct mk_pci_request *req;
	struct mk_pci_device *dev;
	bool free = true;

	list_for_each_entry(req, requested, list) {
		if (!mk_of_pci_free(req->domain, req->bus, req->devfn)) {
			mk_pci_not_held(&mk_pool, req->domain, req->bus,
					req->devfn);
			free = false;
		}
	}
	if (!free)
		return -ENOENT;

	list_for_each_entry(req, requested, list) {
		dev = mk_of_pci_lend(req->domain, req->bus, req->devfn);
		if (IS_ERR(dev))
			return PTR_ERR(dev);

		guard(mutex)(&mk_resources_lock);
		list_add_tail(&dev->list, &to->pci_devices);
	}
	return 0;
}

/* Back into the tree, which needs no record of its own */
static void mk_pci_move_to_tree(struct list_head *devices)
{
	struct mk_pci_device *dev, *tmp;

	list_for_each_entry_safe(dev, tmp, devices, list) {
		mk_of_pci_take_back(dev->domain, dev->bus,
				    PCI_DEVFN(dev->slot, dev->func));
		list_del(&dev->list);
		kfree(dev);
	}
}

/**
 * mk_pci_move() - Move PCI functions from one holder to another
 * @from: holder they leave
 * @to: holder they join
 * @requested: list of struct mk_pci_request naming them, NULL for all
 *
 * Return: 0 on success, -ENOENT if @from does not hold one of them, or
 * another negative error code.
 */
int mk_pci_move(struct mk_resources *from, struct mk_resources *to,
		const struct list_head *requested)
{
	struct mk_pci_request *req;
	struct mk_pci_device *dev;
	LIST_HEAD(moving);
	bool held = true;

	if (mk_pci_in_tree(from))
		return requested ? mk_pci_move_from_tree(to, requested) : -EINVAL;

	scoped_guard(mutex, &mk_resources_lock) {
		if (!requested) {
			list_splice_tail_init(&from->pci_devices, &moving);
		} else {
			list_for_each_entry(req, requested, list) {
				if (mk_pci_find_req(&from->pci_devices, req))
					continue;
				mk_pci_not_held(from, req->domain, req->bus,
						req->devfn);
				held = false;
			}
			if (!held)
				return -ENOENT;

			list_for_each_entry(req, requested, list) {
				dev = mk_pci_find_req(&from->pci_devices, req);
				if (dev)
					list_move_tail(&dev->list, &moving);
			}
		}
		if (!mk_pci_in_tree(to)) {
			list_splice_tail(&moving, &to->pci_devices);
			return 0;
		}
	}

	mk_pci_move_to_tree(&moving);
	return 0;
}

/**
 * mk_pci_move_one() - Move one PCI function from one holder to another
 * @from: holder it leaves
 * @to: holder it joins
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Return: 0 on success, -ENOENT if @from does not hold it, or another
 * negative error code.
 */
int mk_pci_move_one(struct mk_resources *from, struct mk_resources *to,
		    u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *dev;
	LIST_HEAD(moving);

	if (mk_pci_in_tree(from)) {
		dev = mk_of_pci_lend(domain, bus, devfn);
		if (IS_ERR(dev)) {
			mk_pci_not_held(from, domain, bus, devfn);
			return PTR_ERR(dev);
		}

		guard(mutex)(&mk_resources_lock);
		list_add_tail(&dev->list, &to->pci_devices);
		return 0;
	}

	scoped_guard(mutex, &mk_resources_lock) {
		dev = mk_pci_find(&from->pci_devices, domain, bus, devfn);
		if (!dev) {
			mk_pci_not_held(from, domain, bus, devfn);
			return -ENOENT;
		}
		if (!mk_pci_in_tree(to)) {
			list_move_tail(&dev->list, &to->pci_devices);
			return 0;
		}
		list_move_tail(&dev->list, &moving);
	}

	mk_pci_move_to_tree(&moving);
	return 0;
}

static struct mk_platform_device *mk_platform_find(const struct list_head *devices,
						   const char *name)
{
	struct mk_platform_device *dev;

	list_for_each_entry(dev, devices, list) {
		if (!strcmp(dev->name, name))
			return dev;
	}
	return NULL;
}

/**
 * mk_platform_move() - Move platform devices from one holder to another
 * @from: holder they leave
 * @to: holder they join
 * @requested: list of struct mk_platform_device naming them, NULL for all
 *
 * Return: 0 on success, -ENOENT if @from does not hold one of them.
 */
int mk_platform_move(struct mk_resources *from, struct mk_resources *to,
		     const struct list_head *requested)
{
	struct mk_platform_device *req, *dev;
	bool held = true;

	guard(mutex)(&mk_resources_lock);
	if (!requested) {
		list_splice_tail_init(&from->platform_devices,
				      &to->platform_devices);
		return 0;
	}

	list_for_each_entry(req, requested, list) {
		if (!mk_platform_find(&from->platform_devices, req->name)) {
			pr_err("Platform device '%s' is not held by %s\n",
			       req->name, mk_holder(from));
			held = false;
		}
	}
	if (!held)
		return -ENOENT;

	list_for_each_entry(req, requested, list) {
		dev = mk_platform_find(&from->platform_devices, req->name);
		if (dev)
			list_move_tail(&dev->list, &to->platform_devices);
	}
	return 0;
}
