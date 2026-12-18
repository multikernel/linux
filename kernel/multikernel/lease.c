// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * PCI functions this kernel has let go of, for instances to use.
 *
 * A function moves between kernels by hotplug: mk_do_device_remove()
 * when this kernel stops driving it, mk_do_device_add() when it drives
 * it again. In between, the function is bound to mk_pciback, a driver
 * that does nothing with it but hold it. No other driver of this kernel
 * can bind it, and where an IOMMU confines the DMA of instances,
 * mk_pciback owns the function's DMA, which leaves it in the IOMMU's
 * blocking domain whenever no instance is using it.
 *
 * An instance uses a function under a lease, from the instance's start,
 * or the function's hot add, to the instance's halt, or the function's
 * hot remove. Whatever this kernel sets up for the instance's use of the
 * function, config access, an IOMMU domain, MSI routes, is a devres
 * action in a group of the lease's own, opened when it is granted. Ending
 * the lease releases the group, last set up first, which returns the
 * function to how it was before the lease, held and blocked. Only then is
 * it reset, to stop whatever the instance left it doing: with its MSIs
 * gone, its DMA blocked and its config requests unanswered, nothing the
 * instance still does can interleave with the reset. Bus mastering goes
 * off before all that, so that a function the instance left running
 * stops its DMA rather than faulting on the blocked domain.
 */

#define pr_fmt(fmt) "mk_lease: " fmt

#include <linux/device.h>
#include <linux/kref.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/pci.h>
#include <linux/property.h>
#include <linux/slab.h>

#include "internal.h"

#define MK_LEASE_DRIVER	"mk_pciback"

static struct pci_driver mk_lease_driver;

/*
 * A lease is found from its function's driver data, which the function's
 * removal clears and frees: the lookup and the reference it takes are
 * made under this lock, and removal clears the data under it.
 */
static DEFINE_SPINLOCK(mk_lease_data_lock);

static bool mk_lease_bound(struct pci_dev *pdev)
{
	struct device_driver *drv = READ_ONCE(pdev->dev.driver);

	return drv && to_pci_driver(drv) == &mk_lease_driver;
}

struct mk_lease *mk_lease_get(struct pci_dev *pdev)
{
	struct mk_lease *lease = NULL;

	guard(spinlock)(&mk_lease_data_lock);
	if (mk_lease_bound(pdev))
		lease = pci_get_drvdata(pdev);
	if (lease)
		kref_get(&lease->ref);
	return lease;
}

static void mk_lease_release(struct kref *ref)
{
	struct mk_lease *lease = container_of(ref, struct mk_lease, ref);

	mutex_destroy(&lease->lock);
	kfree(lease);
}

void mk_lease_put(struct mk_lease *lease)
{
	kref_put(&lease->ref, mk_lease_release);
}

/**
 * mk_lease_leave - Take a function off its holder's list
 * @lease: The function's lease, on a list or not
 *
 * Under mk_resources_lock. Drops the list's reference, which is not the
 * caller's.
 */
void mk_lease_leave(struct mk_lease *lease)
{
	lockdep_assert_held(&mk_resources_lock);

	if (!lease->owner)
		return;
	list_del_init(&lease->list);
	lease->owner = NULL;
	mk_lease_put(lease);
}

/* Whether this kernel let go of the function, lent or not */
bool mk_lease_held(struct pci_dev *pdev)
{
	return mk_lease_bound(pdev);
}

/* Whether a driver of this kernel has the function, which it then cannot lend */
bool mk_lease_driven(struct pci_dev *pdev)
{
	return READ_ONCE(pdev->dev.driver) && !mk_lease_bound(pdev);
}

static int mk_lease_probe(struct pci_dev *pdev, const struct pci_device_id *id)
{
	struct mk_lease *lease;
	int ret;

	lease = kzalloc_obj(*lease);
	if (!lease)
		return -ENOMEM;
	lease->pdev = pdev;
	kref_init(&lease->ref);
	mutex_init(&lease->lock);
	INIT_LIST_HEAD(&lease->list);

	/*
	 * One owner for every function, as an IOMMU group has one. No
	 * instance, which may be freed and reused.
	 */
	ret = mk_iommu_claim(pdev, &mk_lease_driver);
	if (ret) {
		kfree(lease);
		return ret;
	}

	scoped_guard(spinlock, &mk_lease_data_lock)
		pci_set_drvdata(pdev, lease);
	return 0;
}

static void mk_lease_end(struct mk_lease *lease, bool reset)
{
	lockdep_assert_held(&lease->lock);

	if (!lease->holder)
		return;

	if (reset)
		pci_clear_master(lease->pdev);
	devres_release_group(&lease->pdev->dev, lease);

	/* Only tries for the device lock: remove holds it while it waits for ours */
	if (reset)
		pci_try_reset_function(lease->pdev);

	mk_instance_put(lease->holder);
	lease->holder = NULL;
}

/* The function went away, a lease or not: there is nothing left to reset */
static void mk_lease_remove(struct pci_dev *pdev)
{
	struct mk_lease *lease = pci_get_drvdata(pdev);

	scoped_guard(spinlock, &mk_lease_data_lock)
		pci_set_drvdata(pdev, NULL);
	scoped_guard(mutex, &lease->lock) {
		mk_lease_end(lease, false);
		lease->gone = true;
	}
	if (lease->name) {
		device_remove_software_node(&pdev->dev);
		fwnode_remove_software_node(lease->name);
	}
	/* No holder has a function this kernel no longer holds */
	scoped_guard(mutex, &mk_resources_lock)
		mk_lease_leave(lease);
	mk_iommu_unclaim(pdev);
	mk_lease_put(lease);
}

static struct pci_driver mk_lease_driver = {
	.name			= MK_LEASE_DRIVER,
	.probe			= mk_lease_probe,
	.remove			= mk_lease_remove,
	/* The claim is ours, not the default domain the driver core would take */
	.driver_managed_dma	= true,
	.driver = {
		/* A sysfs unbind would hand the function back under an instance */
		.suppress_bind_attrs = true,
	},
};

/**
 * mk_lease_bind - Hold a function this kernel no longer drives
 * @pdev: The function, with no driver bound
 *
 * Returns: 0 on success, -EBUSY if another driver has it, -EINVAL for a
 * bridge, or another negative error code
 */
int mk_lease_bind(struct pci_dev *pdev)
{
	int ret;

	/*
	 * A bridge stays with this kernel, as the ones above every lent
	 * function do: an instance sees each of its buses as a root.
	 */
	if (pci_is_bridge(pdev))
		return -EINVAL;

	if (mk_lease_bound(pdev))
		return 0;
	if (pdev->dev.driver)
		return -EBUSY;

	ret = driver_set_override(&pdev->dev, &pdev->driver_override,
				  MK_LEASE_DRIVER, strlen(MK_LEASE_DRIVER));
	if (ret)
		return ret;

	ret = device_driver_attach(&mk_lease_driver.driver, &pdev->dev);
	if (!ret)
		mk_iommu_reprobe_group(pdev);
	return ret;
}

/**
 * mk_lease_label - Give a held function the name it had in this kernel
 * @pdev: The function, held
 * @label: The name
 *
 * A kernel described by its device tree has the label on the function's
 * node. This one may not, so the function gets a software node with the
 * label, read like the other as a device property. It goes when the
 * function is no longer held. A "label" property of the function's ACPI
 * companion, which no PCI function is known to carry, would be read
 * first.
 *
 * Returns: 0 on success, -ENODEV if the function is not held, -EBUSY if
 * it has a software node already, or another negative error code
 */
int mk_lease_label(struct pci_dev *pdev, const char *label)
{
	const struct property_entry props[] = {
		PROPERTY_ENTRY_STRING("label", label),
		{ }
	};
	struct fwnode_handle *name;
	struct mk_lease *lease;
	int ret;

	lease = mk_lease_get(pdev);
	if (!lease)
		return -ENODEV;

	name = fwnode_create_software_node(props, NULL);
	if (IS_ERR(name)) {
		ret = PTR_ERR(name);
		goto out;
	}

	scoped_guard(mutex, &lease->lock) {
		ret = lease->gone ? -ENODEV :
		      device_add_software_node(&pdev->dev,
					       to_software_node(name));
		if (!ret)
			lease->name = name;
	}
	if (ret)
		fwnode_remove_software_node(name);
out:
	mk_lease_put(lease);
	return ret;
}

/**
 * mk_lease_unbind - Let go of a function for this kernel to drive again
 * @pdev: The function
 *
 * The caller clears the driver override as it binds a driver of its own.
 *
 * Returns: 0 on success, or a negative error code
 */
int mk_lease_unbind(struct pci_dev *pdev)
{
	struct mk_lease *lease = mk_lease_get(pdev);
	bool lent;

	if (!lease)
		return 0;

	scoped_guard(mutex, &lease->lock)
		lent = lease->holder;
	/* An instance that has it, running or not, gives it back first */
	scoped_guard(mutex, &mk_resources_lock)
		lent |= lease->owner && lease->owner != &mk_pool;
	mk_lease_put(lease);
	if (lent)
		return -EBUSY;

	device_release_driver(&pdev->dev);
	mk_iommu_reprobe_group(pdev);
	return 0;
}

static int mk_lease_start(struct mk_instance *instance, struct mk_lease *lease)
{
	struct pci_dev *pdev = lease->pdev;
	int ret;

	lockdep_assert_held(&lease->lock);

	if (lease->gone)
		return -ENODEV;
	if (lease->holder)
		return -EBUSY;

	if (!devres_open_group(&pdev->dev, lease, GFP_KERNEL))
		return -ENOMEM;

	ret = mk_pciback_lend(instance, pdev);
	if (!ret)
		ret = mk_iommu_confine(instance, pdev);
	if (!ret)
		ret = mk_arch_lease_grant(instance, pdev);
	if (ret) {
		devres_release_group(&pdev->dev, lease);
		return ret;
	}

	lease->holder = mk_instance_get(instance);
	return 0;
}

/**
 * mk_lease_grant - Give an instance a function until mk_lease_fence()
 * @instance: The instance, about to start or running
 * @pdev: The function, which this kernel does not drive
 *
 * Returns: 0 on success, -EBUSY if a driver of this kernel or another
 * instance has the function, or another negative error code
 */
int mk_lease_grant(struct mk_instance *instance, struct pci_dev *pdev)
{
	struct mk_lease *lease;
	int ret;

	ret = mk_lease_bind(pdev);
	if (ret)
		return ret;
	lease = mk_lease_get(pdev);
	if (!lease)
		return -ENODEV;

	scoped_guard(mutex, &lease->lock)
		ret = mk_lease_start(instance, lease);
	mk_lease_put(lease);
	return ret;
}

/**
 * mk_lease_fence - End an instance's lease on a function
 * @instance: The instance, which stopped or no longer has the function
 * @pdev: The function
 *
 * Nothing happens unless @instance holds a lease on @pdev.
 */
void mk_lease_fence(struct mk_instance *instance, struct pci_dev *pdev)
{
	struct mk_lease *lease = mk_lease_get(pdev);

	if (!lease)
		return;

	scoped_guard(mutex, &lease->lock) {
		if (lease->holder == instance)
			mk_lease_end(lease, true);
	}
	mk_lease_put(lease);
}

/**
 * mk_lease_lock - Keep an instance's lease on a function from ending
 * @instance: The instance
 * @pdev: The function
 *
 * For what hangs state off the lease, as devres actions on @pdev.
 *
 * Returns: the lease, locked, or NULL if @instance holds none on @pdev
 */
struct mk_lease *mk_lease_lock(struct mk_instance *instance,
			       struct pci_dev *pdev)
{
	struct mk_lease *lease = mk_lease_get(pdev);

	if (!lease)
		return NULL;

	mutex_lock(&lease->lock);
	if (lease->holder != instance) {
		mk_lease_unlock(lease);
		return NULL;
	}
	return lease;
}

void mk_lease_unlock(struct mk_lease *lease)
{
	mutex_unlock(&lease->lock);
	mk_lease_put(lease);
}

/**
 * mk_lease_allow_msi - Let a leased function write to an MSI doorbell
 * @lease: The lease, locked
 * @doorbell: Address the function writes its MSIs to
 *
 * Allowed until the lease ends.
 *
 * Returns: 0 on success, or a negative error code
 */
int mk_lease_allow_msi(struct mk_lease *lease, phys_addr_t doorbell)
{
	lockdep_assert_held(&lease->lock);
	return mk_iommu_allow_msi(lease->pdev, doorbell);
}

/*
 * The functions an instance is to be lent, each with a reference. Its
 * list may change under a device move while the instance starts, so it
 * is read once, under the lock.
 */
static struct pci_dev **mk_instance_pdevs(struct mk_instance *instance,
					  unsigned int *nr)
{
	struct mk_lease *mine;
	struct pci_dev **pdevs;
	unsigned int n = 0;

	guard(mutex)(&mk_resources_lock);
	list_for_each_entry(mine, &instance->res.pci_devices, list)
		n++;
	pdevs = kcalloc(n, sizeof(*pdevs), GFP_KERNEL);
	if (!pdevs)
		return NULL;

	*nr = 0;
	list_for_each_entry(mine, &instance->res.pci_devices, list)
		pdevs[(*nr)++] = pci_dev_get(mine->pdev);
	return pdevs;
}

/**
 * mk_instance_grant_devices - Lease an instance about to start its functions
 * @instance: The instance
 *
 * Returns: 0 on success, or a negative error code, in which case nothing
 * is leased and the instance must not be started
 */
int mk_instance_grant_devices(struct mk_instance *instance)
{
	struct pci_dev **pdevs;
	unsigned int nr = 0, i;
	int ret = 0;

	pdevs = mk_instance_pdevs(instance, &nr);
	if (!pdevs)
		return -ENOMEM;

	for (i = 0; i < nr && !ret; i++) {
		ret = mk_lease_grant(instance, pdevs[i]);
		if (ret)
			pci_err(pdevs[i], "not lent to instance %d: %d\n",
				instance->id, ret);
	}

	for (i = 0; i < nr; i++)
		pci_dev_put(pdevs[i]);
	kfree(pdevs);

	if (ret)
		mk_instance_fence_devices(instance);
	return ret;
}

/*
 * What an instance holds is what its leases say, whatever its list says
 * at the time: walk the functions mk_pciback has.
 */
struct mk_lease_walk {
	struct mk_instance *instance;
	phys_addr_t start;
	size_t size;
	bool msi;
};

static int mk_lease_for_each(void *data, int (*fn)(struct device *, void *))
{
	return driver_for_each_device(&mk_lease_driver.driver, NULL, data, fn);
}

static int mk_lease_fence_one(struct device *dev, void *data)
{
	mk_lease_fence(data, to_pci_dev(dev));
	return 0;
}

/**
 * mk_instance_fence_devices - End every lease an instance holds
 * @instance: The instance, which halted, or is about to be started afresh
 */
void mk_instance_fence_devices(struct mk_instance *instance)
{
	mk_lease_for_each(instance, mk_lease_fence_one);
}

static int mk_lease_unmap_one(struct device *dev, void *data)
{
	const struct mk_lease_walk *walk = data;
	struct pci_dev *pdev = to_pci_dev(dev);
	struct mk_lease *lease;

	lease = mk_lease_lock(walk->instance, pdev);
	if (lease) {
		mk_iommu_unmap(pdev, walk->start, walk->size);
		mk_lease_unlock(lease);
	}
	return 0;
}

/**
 * mk_instance_unmap_devices - Cut the leased functions of a running
 * instance off memory it lost
 * @instance: The instance
 * @start: Physical address of the range
 * @size: Size of the range
 */
void mk_instance_unmap_devices(struct mk_instance *instance,
			       phys_addr_t start, size_t size)
{
	struct mk_lease_walk walk = {
		.instance = instance, .start = start, .size = size,
	};

	mk_lease_for_each(&walk, mk_lease_unmap_one);
}

static int mk_lease_map_one(struct device *dev, void *data)
{
	const struct mk_lease_walk *walk = data;
	struct pci_dev *pdev = to_pci_dev(dev);
	struct mk_lease *lease;
	int ret = 0;

	lease = mk_lease_lock(walk->instance, pdev);
	if (lease) {
		ret = walk->msi ? mk_lease_allow_msi(lease, walk->start) :
				  mk_iommu_map(pdev, walk->start, walk->size);
		mk_lease_unlock(lease);
	}
	return ret;
}

/*
 * Let the leased functions of a running instance reach a range, memory or
 * an MSI doorbell. Returns 0, or a negative error code, in which case
 * none of them reaches it.
 */
static int mk_instance_map_leased(struct mk_instance *instance,
				  phys_addr_t start, size_t size, bool msi)
{
	struct mk_lease_walk walk = {
		.instance = instance, .start = start, .size = size, .msi = msi,
	};
	int ret;

	ret = mk_lease_for_each(&walk, mk_lease_map_one);
	if (ret)
		mk_instance_unmap_devices(instance, start, size);
	return ret;
}

/**
 * mk_instance_map_devices - Let the leased functions of a running instance
 * reach memory it gains
 * @instance: The instance
 * @start: Physical address of the range
 * @size: Size of the range
 *
 * To be called before the instance is told about the memory.
 *
 * Returns: 0 on success, or a negative error code, in which case none
 * of them reaches it
 */
int mk_instance_map_devices(struct mk_instance *instance, phys_addr_t start,
			    size_t size)
{
	return mk_instance_map_leased(instance, start, size, false);
}

/**
 * mk_instance_forbid_cpu_msi - Keep the leased functions of a running
 * instance from interrupting a CPU it lost
 * @instance: The instance
 * @cpu: The CPU
 */
void mk_instance_forbid_cpu_msi(struct mk_instance *instance, mk_phys_cpu_t cpu)
{
	phys_addr_t doorbell = mk_arch_cpu_msi_doorbell(cpu);

	if (doorbell)
		mk_instance_unmap_devices(instance, doorbell & PAGE_MASK,
					  PAGE_SIZE);
}

/**
 * mk_instance_allow_cpu_msi - Let the leased functions of a running
 * instance interrupt a CPU it gains
 * @instance: The instance
 * @cpu: The CPU
 *
 * To be called before the instance is told about the CPU.
 *
 * Returns: 0 on success, or a negative error code, in which case none
 * of them can
 */
int mk_instance_allow_cpu_msi(struct mk_instance *instance, mk_phys_cpu_t cpu)
{
	phys_addr_t doorbell = mk_arch_cpu_msi_doorbell(cpu);

	if (!doorbell)
		return 0;
	return mk_instance_map_leased(instance, doorbell & PAGE_MASK,
				      PAGE_SIZE, true);
}

static int __init mk_lease_init(void)
{
	return pci_register_driver(&mk_lease_driver);
}
fs_initcall(mk_lease_init);
