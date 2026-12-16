// SPDX-License-Identifier: GPL-2.0-only
/*
 * The pool this kernel manages: what it owns but does not use itself,
 * free to assign to its instances.
 *
 * Managing a pool is a role, not an identity: any kernel given a baseline
 * becomes a parent, which is what allows spawn kernels to spawn in turn.
 * The pool's memory is kept in mem.c.
 *
 * A spawn keeps no list of its free PCI functions: its boot tree is the
 * record of them, so every PCI function here asks the tree first.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/cleanup.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/slab.h>

#include "internal.h"

/*
 * The lock makes each change of what is free atomic, and a reader's copy
 * consistent. It does not order the moves themselves: offlining a CPU or
 * asking a running instance to take one takes far longer than this lock
 * may be held, and those are serialised by mk_overlay_mutex.
 */
static struct {
	bool active;
	struct mk_cpu_set cpus;		/* Parked, owned by nobody */
	struct list_head pci_devices;	/* struct mk_pci_device */
	struct list_head platform_devices; /* struct mk_platform_device */
	struct mutex lock;
} mk_pool = {
	.pci_devices = LIST_HEAD_INIT(mk_pool.pci_devices),
	.platform_devices = LIST_HEAD_INIT(mk_pool.platform_devices),
	.lock = __MUTEX_INITIALIZER(mk_pool.lock),
};

bool mk_pool_active(void)
{
	return READ_ONCE(mk_pool.active);
}

void mk_pool_activate(void)
{
	WRITE_ONCE(mk_pool.active, true);
}

bool mk_pool_cpu_is_free(mk_phys_cpu_t cpu_id)
{
	guard(mutex)(&mk_pool.lock);
	return mk_cpu_set_contains(&mk_pool.cpus, cpu_id);
}

/**
 * mk_pool_cpus_reserve() - Make room for CPUs about to become free
 * @nr: how many
 *
 * The pool set is the record of which CPUs are parked, so adding to it
 * must not fail once a CPU has parked: reserve while it still runs.
 *
 * Return: 0 on success, -ENOMEM on failure.
 */
int mk_pool_cpus_reserve(unsigned int nr)
{
	guard(mutex)(&mk_pool.lock);
	return mk_cpu_set_reserve(&mk_pool.cpus, nr);
}

int mk_pool_cpu_insert(mk_phys_cpu_t cpu_id)
{
	guard(mutex)(&mk_pool.lock);
	return mk_cpu_set_add(&mk_pool.cpus, cpu_id);
}

void mk_pool_cpu_erase(mk_phys_cpu_t cpu_id)
{
	guard(mutex)(&mk_pool.lock);
	mk_cpu_set_del(&mk_pool.cpus, cpu_id);
}

/**
 * mk_pool_cpus_snapshot() - Add every free CPU to a set of the caller's
 * @dst: set to add to
 *
 * Return: 0 on success, -ENOMEM on failure.
 */
int mk_pool_cpus_snapshot(struct mk_cpu_set *dst)
{
	guard(mutex)(&mk_pool.lock);
	return mk_cpu_set_add_all(dst, &mk_pool.cpus);
}

static bool mk_pool_cpu_lendable(mk_phys_cpu_t phys_cpu, mk_phys_cpu_t kind)
{
	if (!mk_cpu_set_contains(&mk_pool.cpus, phys_cpu)) {
		pr_err("CPU %llu not available in the pool\n", phys_cpu);
		return false;
	}

	if (!mk_arch_cpu_unclaimed(phys_cpu) &&
	    arch_cpu_from_physical_id(phys_cpu) < 0) {
		pr_err("Physical CPU %llu not found in logical CPU map\n",
		       phys_cpu);
		return false;
	}

	if (!mk_cpus_same_kind(phys_cpu, kind)) {
		pr_err("CPU %llu is not of the same kind as CPU %llu\n",
		       phys_cpu, kind);
		return false;
	}
	return true;
}

/**
 * mk_pool_cpus_lend() - Move free CPUs from the pool to an instance
 * @instance: Target instance
 * @cpus: Set of physical CPU IDs to move
 *
 * All of them move or none does.
 *
 * Return: 0 on success, -EBUSY if a CPU is not free in the pool or does
 * not fit the instance, or another negative error code.
 */
int mk_pool_cpus_lend(struct mk_instance *instance,
		      const struct mk_cpu_set *cpus)
{
	unsigned int i, nr = mk_cpu_set_count(cpus);
	mk_phys_cpu_t phys_cpu, kind;
	bool lendable = true;
	int ret;

	if (!cpus || !instance->cpus || !mk_pool_active())
		return -EINVAL;
	if (!nr)
		return 0;

	kind = mk_cpu_set_first(mk_cpu_set_empty(instance->cpus) ?
				cpus : instance->cpus);

	guard(mutex)(&mk_pool.lock);
	mk_cpu_set_for_each(i, phys_cpu, cpus)
		lendable &= mk_pool_cpu_lendable(phys_cpu, kind);
	if (!lendable)
		return -EBUSY;

	ret = mk_cpu_set_reserve(instance->cpus, nr);
	if (ret)
		return ret;

	mk_cpu_set_for_each(i, phys_cpu, cpus) {
		mk_cpu_set_del(&mk_pool.cpus, phys_cpu);
		mk_cpu_set_add(instance->cpus, phys_cpu);
	}
	return 0;
}

/**
 * mk_pool_cpus_return() - Move CPUs from an instance back to the pool
 * @instance: Source instance
 * @cpus: Set of physical CPU IDs to return (may be instance->cpus itself)
 *
 * All of them move or none does.
 *
 * Return: 0 on success, -EINVAL if a CPU is not the instance's, or
 * another negative error code.
 */
int mk_pool_cpus_return(struct mk_instance *instance,
			const struct mk_cpu_set *cpus)
{
	unsigned int i, nr = mk_cpu_set_count(cpus);
	mk_phys_cpu_t phys_cpu;
	bool owned = true;
	int ret;

	if (!cpus || !instance->cpus || !mk_pool_active())
		return -EINVAL;
	if (!nr)
		return 0;

	mk_cpu_set_for_each(i, phys_cpu, cpus) {
		if (!mk_cpu_set_contains(instance->cpus, phys_cpu)) {
			pr_err("CPU %llu not assigned to instance %d (%s)\n",
			       phys_cpu, instance->id, instance->name);
			owned = false;
		}
	}
	if (!owned)
		return -EINVAL;

	guard(mutex)(&mk_pool.lock);
	ret = mk_cpu_set_reserve(&mk_pool.cpus, nr);
	if (ret)
		return ret;

	/*
	 * @cpus may alias instance->cpus (returning everything on
	 * teardown), so walk it back-to-front: a deletion then never
	 * shifts entries the walk has yet to visit.
	 */
	for (i = nr; i-- > 0; ) {
		phys_cpu = cpus->ids[i];
		mk_cpu_set_add(&mk_pool.cpus, phys_cpu);
		mk_cpu_set_del(instance->cpus, phys_cpu);
	}
	return 0;
}

static struct mk_pci_device *mk_pci_device_find(const struct list_head *devices,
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
static struct mk_pci_device *mk_pool_pci_find_req(const struct mk_pci_device *req)
{
	struct mk_pci_device *dev;

	dev = mk_pci_device_find(&mk_pool.pci_devices, req->domain, req->bus,
				 PCI_DEVFN(req->slot, req->func));
	if (dev && dev->vendor == req->vendor && dev->device == req->device)
		return dev;
	return NULL;
}

bool mk_pool_pci_is_free(u16 domain, u8 bus, u8 devfn)
{
	if (mk_manifest_phys())
		return mk_of_pci_free(domain, bus, devfn);

	guard(mutex)(&mk_pool.lock);
	return mk_pci_device_find(&mk_pool.pci_devices, domain, bus, devfn) != NULL;
}

/**
 * mk_pool_pci_label() - Copy the label of a PCI function free in the pool
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @label: Buffer left untouched when the function has no label
 * @size: Size of @label
 */
void mk_pool_pci_label(u16 domain, u8 bus, u8 devfn, char *label, size_t size)
{
	struct mk_pci_device *dev;

	if (mk_manifest_phys()) {
		mk_of_pci_label(domain, bus, devfn, label, size);
		return;
	}

	guard(mutex)(&mk_pool.lock);
	dev = mk_pci_device_find(&mk_pool.pci_devices, domain, bus, devfn);
	if (dev && dev->label[0])
		strscpy(label, dev->label, size);
}

/**
 * mk_pool_pci_insert() - List a PCI function as free in the pool
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @label: Name the function had in this kernel, NULL or "" for none
 *
 * Return: 0 on success, -EEXIST if already free in the pool, -ENODEV if
 * the function does not exist, -ENOMEM on allocation failure.
 */
int mk_pool_pci_insert(u16 domain, u8 bus, u8 devfn, const char *label)
{
	struct mk_pci_device *dev;
	struct pci_dev *pdev;

	if (mk_pool_pci_is_free(domain, bus, devfn))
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

	guard(mutex)(&mk_pool.lock);
	list_add_tail(&dev->list, &mk_pool.pci_devices);
	return 0;
}

/**
 * mk_pool_pci_erase() - Drop a PCI function from the pool's list
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Return: 0 on success, -ENOENT if the function is not listed.
 */
int mk_pool_pci_erase(u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *dev;

	guard(mutex)(&mk_pool.lock);
	dev = mk_pci_device_find(&mk_pool.pci_devices, domain, bus, devfn);
	if (!dev)
		return -ENOENT;

	list_del(&dev->list);
	kfree(dev);
	return 0;
}

/* A spawn lends out of its tree */
static int mk_pool_pci_lend_of(struct mk_instance *instance,
			       const struct list_head *requested)
{
	struct mk_pci_device *req;
	bool free = true;
	int ret;

	list_for_each_entry(req, requested, list) {
		if (!mk_of_pci_free(req->domain, req->bus,
				    PCI_DEVFN(req->slot, req->func))) {
			pr_err("PCI device %04x:%02x:%02x.%x is not this kernel's to lend, or a driver has it\n",
			       req->domain, req->bus, req->slot, req->func);
			free = false;
		}
	}
	if (!free)
		return -ENOENT;

	list_for_each_entry(req, requested, list) {
		ret = mk_of_pci_lend(instance, req->domain, req->bus,
				     PCI_DEVFN(req->slot, req->func));
		if (ret)
			return ret;
	}
	return 0;
}

/**
 * mk_pool_pci_lend() - Move free PCI functions from the pool to an instance
 * @instance: Target instance
 * @requested: List of struct mk_pci_device naming the functions
 *
 * Return: 0 on success, -ENOENT if one of them is not free in the pool,
 * or another negative error code.
 */
int mk_pool_pci_lend(struct mk_instance *instance,
		     const struct list_head *requested)
{
	struct mk_pci_device *req, *dev;
	bool free = true;
	int ret;

	if (mk_manifest_phys()) {
		ret = mk_pool_pci_lend_of(instance, requested);
		if (ret)
			return ret;
		instance->pci_devices_valid = true;
		return 0;
	}

	guard(mutex)(&mk_pool.lock);
	list_for_each_entry(req, requested, list) {
		if (!mk_pool_pci_find_req(req)) {
			pr_err("PCI device %04x:%04x@%04x:%02x:%02x.%x not available in root pool\n",
			       req->vendor, req->device, req->domain,
			       req->bus, req->slot, req->func);
			free = false;
		}
	}
	if (!free)
		return -ENOENT;

	list_for_each_entry(req, requested, list) {
		dev = mk_pool_pci_find_req(req);
		if (!dev)
			continue;
		list_move_tail(&dev->list, &instance->pci_devices);
		instance->pci_device_count++;
	}
	instance->pci_devices_valid = true;
	return 0;
}

/**
 * mk_pool_pci_lend_one() - Move one free PCI function to an instance
 * @instance: Target instance
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_pool_pci_lend_one(struct mk_instance *instance,
			 u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *dev;
	int ret;

	if (mk_manifest_phys()) {
		ret = mk_of_pci_lend(instance, domain, bus, devfn);
		if (ret)
			pr_err("PCI device %04x:%02x:%02x.%x is not this kernel's to lend\n",
			       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return ret;
	}

	guard(mutex)(&mk_pool.lock);
	dev = mk_pci_device_find(&mk_pool.pci_devices, domain, bus, devfn);
	if (!dev) {
		pr_err("PCI device %04x:%02x:%02x.%x not found in root pool\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn));
		return -ENOENT;
	}

	list_move_tail(&dev->list, &instance->pci_devices);
	instance->pci_device_count++;
	instance->pci_devices_valid = true;
	return 0;
}

/* The function is free again; on a spawn its tree says so */
static void mk_pool_pci_take_back(struct mk_pci_device *dev)
{
	if (mk_manifest_phys()) {
		mk_of_pci_take_back(dev->domain, dev->bus,
				    PCI_DEVFN(dev->slot, dev->func));
		list_del(&dev->list);
		kfree(dev);
		return;
	}

	guard(mutex)(&mk_pool.lock);
	list_move_tail(&dev->list, &mk_pool.pci_devices);
}

/**
 * mk_pool_pci_return_one() - Move one PCI function of an instance back
 * @instance: Source instance
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_pool_pci_return_one(struct mk_instance *instance,
			   u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *dev;

	if (!instance->pci_devices_valid) {
		pr_err("Instance %d PCI devices not initialized\n", instance->id);
		return -EINVAL;
	}

	dev = mk_pci_device_find(&instance->pci_devices, domain, bus, devfn);
	if (!dev) {
		pr_err("PCI device %04x:%02x:%02x.%x not found in instance %d\n",
		       domain, bus, PCI_SLOT(devfn), PCI_FUNC(devfn),
		       instance->id);
		return -ENOENT;
	}

	mk_pool_pci_take_back(dev);
	instance->pci_device_count--;
	return 0;
}

/**
 * mk_pool_pci_return() - Move every PCI function of an instance back
 * @instance: Source instance
 */
void mk_pool_pci_return(struct mk_instance *instance)
{
	struct mk_pci_device *dev, *tmp;

	list_for_each_entry_safe(dev, tmp, &instance->pci_devices, list)
		mk_pool_pci_take_back(dev);
	instance->pci_device_count = 0;
	instance->pci_devices_valid = false;
}

static struct mk_platform_device *mk_pool_platform_find(const char *name)
{
	struct mk_platform_device *dev;

	list_for_each_entry(dev, &mk_pool.platform_devices, list) {
		if (!strcmp(dev->name, name))
			return dev;
	}
	return NULL;
}

/* @dev is the pool's from here on */
void mk_pool_platform_insert(struct mk_platform_device *dev)
{
	guard(mutex)(&mk_pool.lock);
	list_add_tail(&dev->list, &mk_pool.platform_devices);
}

/**
 * mk_pool_platform_lend() - Move free platform devices to an instance
 * @instance: Target instance
 * @requested: List of struct mk_platform_device naming the devices
 *
 * Return: 0 on success, -ENOENT if one of them is not free in the pool.
 */
int mk_pool_platform_lend(struct mk_instance *instance,
			  const struct list_head *requested)
{
	struct mk_platform_device *req, *dev;
	bool free = true;

	guard(mutex)(&mk_pool.lock);
	list_for_each_entry(req, requested, list) {
		if (!mk_pool_platform_find(req->name)) {
			pr_err("Platform device '%s' not available in root pool\n",
			       req->name);
			free = false;
		}
	}
	if (!free)
		return -ENOENT;

	list_for_each_entry(req, requested, list) {
		dev = mk_pool_platform_find(req->name);
		if (!dev)
			continue;
		list_move_tail(&dev->list, &instance->platform_devices);
		instance->platform_device_count++;
	}
	instance->platform_devices_valid = true;
	return 0;
}

/**
 * mk_pool_platform_return() - Move every platform device of an instance back
 * @instance: Source instance
 */
void mk_pool_platform_return(struct mk_instance *instance)
{
	scoped_guard(mutex, &mk_pool.lock)
		list_splice_tail_init(&instance->platform_devices,
				      &mk_pool.platform_devices);
	instance->platform_device_count = 0;
	instance->platform_devices_valid = false;
}

/* Forget the devices listed as free; where they are bound is not changed */
void mk_pool_devices_clear(void)
{
	struct mk_platform_device *plat_dev, *plat_tmp;
	struct mk_pci_device *pci_dev, *pci_tmp;

	guard(mutex)(&mk_pool.lock);
	list_for_each_entry_safe(pci_dev, pci_tmp, &mk_pool.pci_devices, list) {
		list_del(&pci_dev->list);
		kfree(pci_dev);
	}
	list_for_each_entry_safe(plat_dev, plat_tmp, &mk_pool.platform_devices,
				 list) {
		list_del(&plat_dev->list);
		kfree(plat_dev);
	}
}

/**
 * mk_pool_read_devices() - Run a callback on the lists of free devices
 * @fn: callback, given the PCI list, the platform list and @data
 * @data: opaque argument passed to @fn
 *
 * The lists do not change under @fn, which must not call back into the
 * pool.
 *
 * Return: what @fn returned.
 */
int mk_pool_read_devices(int (*fn)(const struct list_head *pci_devices,
				   const struct list_head *platform_devices,
				   void *data), void *data)
{
	guard(mutex)(&mk_pool.lock);
	return fn(&mk_pool.pci_devices, &mk_pool.platform_devices, data);
}
