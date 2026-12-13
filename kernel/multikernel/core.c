// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 */
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/cpumask.h>
#include <linux/cpu.h>
#include <linux/delay.h>
#include <linux/iopoll.h>
#include <linux/io.h>
#include <linux/kexec.h>
#include <linux/multikernel.h>
#include <linux/panic.h>
#include <linux/notifier.h>
#include <linux/pci.h>
#include <linux/reboot.h>
#include <linux/suspend.h>
#include <linux/vmalloc.h>
#include "internal.h"

static BLOCKING_NOTIFIER_HEAD(mk_stop_notifiers);

int mk_register_stop_notifier(struct notifier_block *nb)
{
	return blocking_notifier_chain_register(&mk_stop_notifiers, nb);
}
EXPORT_SYMBOL_GPL(mk_register_stop_notifier);

int mk_unregister_stop_notifier(struct notifier_block *nb)
{
	return blocking_notifier_chain_unregister(&mk_stop_notifiers, nb);
}
EXPORT_SYMBOL_GPL(mk_unregister_stop_notifier);

static void mk_instance_notify_stopped(struct mk_instance *instance)
{
	blocking_notifier_call_chain(&mk_stop_notifiers, 0, instance);
}

static void mk_instance_return_all_cpus(struct mk_instance *instance)
{
	if (!instance || mk_cpu_set_empty(instance->cpus))
		return;

	if (instance == mk_self || instance == host_instance)
		return;

	mk_instance_return_cpus(instance, instance->cpus);
}

static void mk_instance_return_pci_devices(struct mk_instance *instance)
{
	struct mk_pci_device *pci_dev, *pci_tmp;
	int returned_count = 0;

	if (!instance || !instance->pci_devices_valid)
		return;

	if (instance == mk_self || instance == host_instance)
		return;

	/* A CPU still on may drive them, BARs mapped: they stay with nobody */
	if (!mk_cpu_set_empty(instance->cpus_started)) {
		pr_warn("Instance %d (%s): keeping its PCI devices, a CPU of it is still on\n",
			instance->id, instance->name);
		goto cleanup;
	}

	if (!mk_self) {
		pr_warn("Cannot return PCI devices from instance %d (%s): no self instance\n",
			instance->id, instance->name);
		goto cleanup;
	}

	/* A spawn's pool is its tree; the device just loses its reserved status */
	if (mk_manifest_phys()) {
		list_for_each_entry(pci_dev, &instance->pci_devices, list) {
			mk_of_pci_take_back(pci_dev->domain, pci_dev->bus,
					    PCI_DEVFN(pci_dev->slot, pci_dev->func));
			returned_count++;
		}
		goto done;
	}

	list_for_each_entry_safe(pci_dev, pci_tmp, &instance->pci_devices, list) {
		struct mk_pci_device *self_dev;

		self_dev = kzalloc_obj(*self_dev, GFP_KERNEL);
		if (!self_dev)
			continue;

		*self_dev = *pci_dev;
		INIT_LIST_HEAD(&self_dev->list);

		list_add_tail(&self_dev->list, &mk_self->pci_devices);
		mk_self->pci_device_count++;
		mk_self->pci_devices_valid = true;

		pr_debug("Returned PCI device %04x:%02x:%02x.%d from instance %d to root\n",
			 self_dev->domain, self_dev->bus, self_dev->slot,
			 self_dev->func, instance->id);

		returned_count++;
	}

done:
	if (returned_count > 0) {
		pr_info("Returned %d PCI devices from instance %d (%s) to self instance\n",
			returned_count, instance->id, instance->name);
	}

cleanup:
	list_for_each_entry_safe(pci_dev, pci_tmp, &instance->pci_devices, list) {
		list_del(&pci_dev->list);
		kfree(pci_dev);
	}
	instance->pci_device_count = 0;
	instance->pci_devices_valid = false;
}

static void mk_instance_return_platform_devices(struct mk_instance *instance)
{
	struct mk_platform_device *plat_dev, *plat_tmp;
	int returned_count = 0;

	if (!instance || !instance->platform_devices_valid)
		return;

	if (instance == mk_self || instance == host_instance)
		return;

	if (!mk_self) {
		pr_warn("Cannot return platform devices from instance %d (%s): no self instance\n",
			instance->id, instance->name);
		goto cleanup;
	}

	list_for_each_entry_safe(plat_dev, plat_tmp, &instance->platform_devices, list) {
		struct mk_platform_device *self_dev;

		self_dev = kzalloc_obj(*self_dev, GFP_KERNEL);
		if (!self_dev)
			continue;

		*self_dev = *plat_dev;
		INIT_LIST_HEAD(&self_dev->list);

		list_add_tail(&self_dev->list, &mk_self->platform_devices);
		mk_self->platform_device_count++;
		mk_self->platform_devices_valid = true;

		pr_debug("Returned platform device '%s' from instance %d to root\n",
			 self_dev->name, instance->id);

		returned_count++;
	}

	if (returned_count > 0) {
		pr_info("Returned %d platform devices from instance %d (%s) to self instance\n",
			returned_count, instance->id, instance->name);
	}

cleanup:
	list_for_each_entry_safe(plat_dev, plat_tmp, &instance->platform_devices, list) {
		list_del(&plat_dev->list);
		kfree(plat_dev);
	}
	instance->platform_device_count = 0;
	instance->platform_devices_valid = false;
}

/*
 * While a backup that will take a core of this kernel is active, a CPU
 * that stops here saves its registers for it; a plain park needs none.
 */
static atomic_t mk_dump_backups = ATOMIC_INIT(0);

bool mk_crash_notes_wanted(void)
{
	return atomic_read(&mk_dump_backups) > 0;
}
EXPORT_SYMBOL_GPL(mk_crash_notes_wanted);

static void mk_instance_track_dump(struct mk_instance *instance,
				   enum mk_instance_state old,
				   enum mk_instance_state new)
{
	if (!instance->dumps_host)
		return;
	if (new == MK_STATE_ACTIVE)
		atomic_inc(&mk_dump_backups);
	else if (old == MK_STATE_ACTIVE)
		atomic_dec(&mk_dump_backups);
}

/**
 * mk_instance_alloc_manifest() - Allocate the page a spawn's boot tree goes in
 * @instance: Host-side instance being loaded
 *
 * The page lives as long as the instance, across loads, unloads and
 * re-spawns. Allocating it again is a no-op.
 *
 * Returns 0 on success, -ENOMEM on failure.
 */
int mk_instance_alloc_manifest(struct mk_instance *instance)
{
	if (instance->manifest_phys)
		return 0;

	instance->manifest_phys = mk_pool_zalloc(MK_MANIFEST_SIZE);
	return instance->manifest_phys ? 0 : -ENOMEM;
}

static void mk_instance_free_manifest(struct mk_instance *instance)
{
	if (!instance->manifest_phys)
		return;

	mk_pool_zfree(instance->manifest_phys, MK_MANIFEST_SIZE);
	instance->manifest_phys = 0;
}

static void mk_instance_release(struct kref *kref)
{
	struct mk_instance *instance = container_of(kref, struct mk_instance, refcount);

	pr_info("Releasing multikernel instance %d (%s), returning resources to root\n",
		instance->id, instance->name);

	mk_instance_return_all_cpus(instance);
	mk_instance_return_platform_devices(instance);
	mk_virtio_devices_free(instance);
	mk_instance_free_memory(instance);
	/* After the memory, which is where the CPUs are seen off */
	mk_instance_return_pci_devices(instance);
	mk_instance_free_manifest(instance);
	mk_instance_free_ring(instance);

	mk_instance_track_dump(instance, instance->state, MK_STATE_READY);
	kfree(instance->host_tree);
	kfree(instance->framebuffer);
	kfree(instance->cmdline);
	mk_cpu_set_free(instance->cpus);
	kfree(instance->name);
	kfree(instance);
}

/**
 * Instance reference counting
 */
struct mk_instance *mk_instance_get(struct mk_instance *instance)
{
	if (instance)
		kref_get(&instance->refcount);
	return instance;
}

void mk_instance_put(struct mk_instance *instance)
{
	if (instance)
		kref_put(&instance->refcount, mk_instance_release);
}

/**
 * mk_instance_alloc - Construct an unpublished instance record
 * @id: Instance ID to record (a later publish may reassign it)
 * @name: Instance name, copied
 *
 * The record is fully initialized but owns no resources and is not
 * yet visible: not in the IDR, the instance list, or kernfs. Until
 * it is published, dispose of it with mk_instance_free(); afterwards
 * it is shared and must go through mk_instance_put().
 *
 * Returns the instance, or NULL on allocation failure.
 */
struct mk_instance *mk_instance_alloc(int id, const char *name)
{
	struct mk_instance *instance;

	instance = kzalloc_obj(*instance, GFP_KERNEL);
	if (!instance)
		return NULL;

	instance->id = id;
	instance->name = kstrdup(name, GFP_KERNEL);
	if (!instance->name)
		goto err_free_instance;

	instance->cpus = mk_cpu_set_alloc();
	if (!instance->cpus)
		goto err_free_name;

	instance->state = MK_STATE_READY;
	INIT_LIST_HEAD(&instance->memory_regions);
	mutex_init(&instance->pool_lock);
	mutex_init(&instance->image_lock);
	INIT_LIST_HEAD(&instance->list);
	INIT_LIST_HEAD(&instance->pci_devices);
	INIT_LIST_HEAD(&instance->platform_devices);
	INIT_LIST_HEAD(&instance->virtio_devices);
	kref_init(&instance->refcount);

	return instance;

err_free_name:
	kfree(instance->name);
err_free_instance:
	kfree(instance);
	return NULL;
}

/**
 * mk_instance_publish - Make a constructed instance findable
 * @instance: Instance from mk_instance_alloc()
 *
 * Registers the instance in the IDR under its exact id and adds it
 * to the instance list. On failure the instance is untouched and
 * still owned by the caller.
 *
 * Returns 0 on success, negative error code on failure.
 */
int mk_instance_publish(struct mk_instance *instance)
{
	int ret;

	mutex_lock(&mk_instance_mutex);
	ret = idr_alloc(&mk_instance_idr, instance, instance->id,
			instance->id + 1, GFP_KERNEL);
	if (ret < 0) {
		mutex_unlock(&mk_instance_mutex);
		return ret;
	}
	list_add(&instance->list, &mk_instance_list);
	mutex_unlock(&mk_instance_mutex);

	mk_instance_set_state(instance, MK_STATE_READY);
	return 0;
}

/**
 * mk_instance_free - Dispose of a never-published instance record
 * @instance: Instance from mk_instance_alloc(), or NULL
 *
 * Frees the record without returning resources anywhere; a published
 * instance must be dropped with mk_instance_put() instead.
 */
void mk_instance_free(struct mk_instance *instance)
{
	struct mk_pci_device *pci_dev, *pci_tmp;
	struct mk_platform_device *plat_dev, *plat_tmp;

	if (!instance)
		return;

	list_for_each_entry_safe(pci_dev, pci_tmp, &instance->pci_devices, list) {
		list_del(&pci_dev->list);
		kfree(pci_dev);
	}
	list_for_each_entry_safe(plat_dev, plat_tmp, &instance->platform_devices, list) {
		list_del(&plat_dev->list);
		kfree(plat_dev);
	}
	mk_virtio_devices_free(instance);
	mk_instance_free_ring(instance);
	kfree(instance->host_tree);
	kfree(instance->framebuffer);
	mk_cpu_set_free(instance->cpus);
	kfree(instance->name);
	kfree(instance);
}

/**
 * Instance state management
 */
void mk_instance_set_state(struct mk_instance *instance,
			   enum mk_instance_state state)
{
	enum mk_instance_state old_state = instance->state;

	if (old_state == state)
		return;

	/* Senders read it without the instance lock */
	WRITE_ONCE(instance->state, state);
	mk_instance_track_dump(instance, old_state, state);

	/* Whatever stopped it, its ring is no longer ours to drain */
	if (old_state == MK_STATE_ACTIVE)
		mk_ipi_rx_del(instance);

	pr_debug("Instance %d (%s) state: %s -> %s\n",
		 instance->id, instance->name,
		 mk_state_to_string(old_state),
		 mk_state_to_string(state));

	/* TODO: Notify status file of state change
	 * We should store a reference to the status file's kernfs node
	 * and call kernfs_notify() on that specific file, not the directory.
	 */
}

struct mk_instance *mk_instance_find_by_name(const char *name)
{
	struct mk_instance *instance;

	lockdep_assert_held(&mk_instance_mutex);

	if (!name)
		return NULL;

	list_for_each_entry(instance, &mk_instance_list, list) {
		if (instance->name && strcmp(instance->name, name) == 0)
			return instance;
	}

	return NULL;
}

struct mk_instance *mk_instance_find(int mk_id)
{
	struct mk_instance *instance;

	mutex_lock(&mk_instance_mutex);
	instance = idr_find(&mk_instance_idr, mk_id);
	if (instance)
		mk_instance_get(instance);
	mutex_unlock(&mk_instance_mutex);

	return instance;
}

/*
 * A holder of a reference asks whether its instance was destroyed
 * meanwhile. The id alone cannot tell: a later instance may reuse it.
 */
bool mk_instance_alive(struct mk_instance *instance)
{
	bool alive;

	mutex_lock(&mk_instance_mutex);
	alive = idr_find(&mk_instance_idr, instance->id) == instance;
	mutex_unlock(&mk_instance_mutex);

	return alive;
}

/**
 * mk_instance_start - Start an instance from its freshly copied image
 * @instance: The instance, not running
 * @image: Its kernel image, ready to boot
 *
 * Gives the instance what it reaches from its first instruction on, its
 * rings and leases on its PCI functions, then starts it. The leases end
 * when it halts, see mk_instance_settle_halted(), or here if it never
 * starts.
 *
 * Returns 0 once the instance runs, or a negative error code.
 */
int mk_instance_start(struct mk_instance *instance, struct kimage *image)
{
	int ret;

	/*
	 * Start the instance with empty rings. They outlive the kernel that
	 * was using them, so a new instance would otherwise inherit that
	 * kernel's indices and any slot it left half written - which stalls
	 * the reader, since an unpublished slot means "the sender is still
	 * filling this one". Anything left in there, in either direction,
	 * belongs to a kernel that is gone.
	 */
	if (instance->ipi_data) {
		memset(instance->ipi_data, 0, sizeof(*instance->ipi_data));
		mk_doorbell_reset(instance);
		ret = mk_ipi_rx_add(instance);
		if (ret)
			return ret;
	}

	/* A previous run that died without a word left its leases */
	mk_instance_fence_devices(instance);

	ret = mk_instance_grant_devices(instance);
	if (ret) {
		pr_err("Instance %d: its PCI functions cannot be lent: %d\n",
		       instance->id, ret);
		mk_ipi_rx_del(instance);
		return ret;
	}

	ret = mk_instance_start_boot_cpu(instance, image);
	if (ret) {
		mk_instance_fence_devices(instance);
		mk_ipi_rx_del(instance);
		return ret;
	}

	mk_instance_set_state(instance, MK_STATE_ACTIVE);
	pr_info("Multikernel instance %d is now active\n", instance->id);
	return 0;
}

bool multikernel_allow_emergency_restart(void)
{
	struct mk_instance *instance;
	bool has_active_spawn = false;

	mutex_lock(&mk_instance_mutex);
	list_for_each_entry(instance, &mk_instance_list, list) {
		if (instance == mk_self || instance == host_instance)
			continue;

		if (instance->state == MK_STATE_ACTIVE ||
		    instance->state == MK_STATE_LOADED) {
			pr_info("Found active spawn instance %d (%s) in state %d\n",
				 instance->id, instance->name, instance->state);
			has_active_spawn = true;
			break;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	if (has_active_spawn) {
		pr_info("emergency_restart() BLOCKED: spawn kernel instance(s) active\n");
	} else {
		pr_info("emergency_restart() ALLOWED: no active spawn instances\n");
	}

	return !has_active_spawn;
}

/**
 * CPU management functions for instances
 */

/**
 * mk_instance_confirm_parked() - Wait for an instance's CPUs to park
 * @instance: Instance that has been shut down
 *
 * A halted instance acknowledges the shutdown before its CPUs have
 * actually reached the park page: they still have to run the rest of the
 * shutdown path, which lives in the instance's own kernel image. Loading
 * a new image over that memory while a CPU is still executing it kills
 * the machine, so callers that are about to rewrite the image wait here
 * first.
 *
 * Returns 0 when every CPU is parked, -EBUSY if any did not get there.
 */
int mk_instance_confirm_parked(struct mk_instance *instance)
{
	mk_phys_cpu_t phys_cpu;
	unsigned int i;
	int ret, failed = 0;

	/* Empty until the instance first ran, so nothing of it is executing */
	mk_cpu_set_for_each(i, phys_cpu, instance->cpus_started) {
		ret = mk_arch_confirm_parked(phys_cpu);
		if (ret) {
			pr_err("Instance %d (%s): CPU %llu is not parked: %d\n",
			       instance->id, instance->name, phys_cpu, ret);
			failed++;
		}
	}

	return failed ? -EBUSY : 0;
}

/**
 * mk_instance_transfer_cpus() - Transfer CPUs from root to instance
 * @instance: Target instance
 * @cpus: Set of physical CPU IDs to transfer
 *
 * Transfers CPUs from self instance to the target instance.
 * Validates that CPUs are available in root.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_instance_transfer_cpus(struct mk_instance *instance,
			       const struct mk_cpu_set *cpus)
{
	unsigned int i, requested_count;
	mk_phys_cpu_t phys_cpu, kind;
	int unavailable = 0;
	char buf[256];
	int ret;

	if (!cpus || !instance->cpus || !mk_pool) {
		pr_err("Invalid CPU sets for transfer\n");
		return -EINVAL;
	}

	requested_count = mk_cpu_set_count(cpus);
	if (requested_count == 0) {
		pr_info("No CPUs requested for instance %d (%s)\n",
			instance->id, instance->name);
		return 0;
	}

	kind = mk_cpu_set_first(mk_cpu_set_empty(instance->cpus) ?
				cpus : instance->cpus);

	mk_cpu_set_for_each(i, phys_cpu, cpus) {
		if (!mk_cpu_set_contains(mk_pool->cpus, phys_cpu)) {
			pr_err("CPU %llu not available in the pool\n",
			       phys_cpu);
			unavailable++;
			continue;
		}

		if (!mk_arch_cpu_unclaimed(phys_cpu) &&
		    arch_cpu_from_physical_id(phys_cpu) < 0) {
			pr_err("Physical CPU %llu not found in logical CPU map\n",
			       phys_cpu);
			unavailable++;
			continue;
		}

		if (!mk_cpus_same_kind(phys_cpu, kind)) {
			pr_err("CPU %llu is not of the same kind as CPU %llu\n",
			       phys_cpu, kind);
			unavailable++;
		}
	}

	if (unavailable > 0) {
		pr_err("Instance %d (%s): %d CPUs are not available\n",
		       instance->id, instance->name, unavailable);
		return -EBUSY;
	}

	ret = mk_cpu_set_reserve(instance->cpus, requested_count);
	if (ret)
		return ret;

	mk_cpu_set_for_each(i, phys_cpu, cpus) {
		mk_cpu_set_del(mk_pool->cpus, phys_cpu);
		mk_cpu_set_add(instance->cpus, phys_cpu);
	}

	mk_cpu_set_format(buf, sizeof(buf), instance->cpus);
	pr_info("Transferred %u CPUs from pool to instance %d (%s): %s\n",
		requested_count, instance->id, instance->name, buf);

	return 0;
}

/**
 * mk_instance_return_cpus() - Return CPUs from instance back to root
 * @instance: Source instance
 * @cpus: Set of physical CPU IDs to return (may be instance->cpus itself)
 *
 * Transfers CPUs from the instance back to self instance.
 * Validates that CPUs are assigned to the source instance.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_instance_return_cpus(struct mk_instance *instance,
			     const struct mk_cpu_set *cpus)
{
	unsigned int i, requested_count;
	mk_phys_cpu_t phys_cpu;
	int not_found = 0;
	char buf[256];
	int ret;

	if (!cpus || !instance->cpus || !mk_pool) {
		pr_err("Invalid CPU sets for return\n");
		return -EINVAL;
	}

	requested_count = mk_cpu_set_count(cpus);
	if (requested_count == 0) {
		pr_info("No CPUs requested to return from instance %d (%s)\n",
			instance->id, instance->name);
		return 0;
	}

	/* Validate all CPUs are assigned to this instance */
	mk_cpu_set_for_each(i, phys_cpu, cpus) {
		if (!mk_cpu_set_contains(instance->cpus, phys_cpu)) {
			pr_err("CPU %llu not assigned to instance %d (%s)\n",
			       phys_cpu, instance->id, instance->name);
			not_found++;
		}
	}

	if (not_found > 0) {
		pr_err("Instance %d (%s): %d CPUs are not assigned to this instance\n",
		       instance->id, instance->name, not_found);
		return -EINVAL;
	}

	ret = mk_cpu_set_reserve(mk_pool->cpus, requested_count);
	if (ret)
		return ret;

	mk_cpu_set_format(buf, sizeof(buf), cpus);

	/*
	 * @cpus may alias instance->cpus (returning everything on
	 * teardown), so walk it back-to-front: a deletion then never
	 * shifts entries the walk has yet to visit.
	 */
	for (i = requested_count; i-- > 0; ) {
		phys_cpu = cpus->ids[i];
		mk_cpu_set_add(mk_pool->cpus, phys_cpu);
		mk_cpu_set_del(instance->cpus, phys_cpu);
	}

	pr_info("Returned %u CPUs from instance %d (%s) to the pool: %s\n",
		requested_count, instance->id, instance->name, buf);

	return 0;
}

/**
 * mk_pool_cpus_returned() - Is every pool CPU back in this kernel?
 *
 * True when the pool holds no free CPU and no instance owns one, so
 * nothing can be sitting in a park loop. Pool memory that parked CPUs
 * execute from may only be freed once this holds. The answer is only as
 * good as the invariant that a CPU is recorded in the pool set or in an
 * instance's set before it parks, which is why the move paths reserve
 * room in the destination set up front.
 */
bool mk_pool_cpus_returned(void)
{
	struct mk_instance *instance;
	bool returned = true;

	if (mk_pool && !mk_cpu_set_empty(mk_pool->cpus))
		return false;

	mutex_lock(&mk_instance_mutex);
	list_for_each_entry(instance, &mk_instance_list, list) {
		if (instance == mk_self)
			continue;

		if (!mk_cpu_set_empty(instance->cpus) ||
		    !mk_cpu_set_empty(instance->cpus_started)) {
			returned = false;
			break;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	return returned;
}

static int mk_instance_reserve_cpus(struct mk_instance *instance,
				    const struct mk_dt_config *config)
{
	if (!config->cpus) {
		pr_warn("No CPU configuration for instance %d (%s)\n",
			instance->id, instance->name);
		return 0;
	}

	return mk_instance_transfer_cpus(instance, config->cpus);
}

static int mk_instance_transfer_pci_devices(struct mk_instance *instance,
					     const struct list_head *requested_devices,
					     int requested_count)
{
	struct mk_pci_device *req_dev, *self_dev, *tmp;
	int transferred = 0;
	int not_found = 0;
	bool found;

	if (requested_count == 0 || list_empty(requested_devices)) {
		pr_info("No PCI devices requested for instance %d (%s)\n",
			instance->id, instance->name);
		instance->pci_devices_valid = true;
		return 0;
	}

	/* A spawn lends out of its tree */
	if (mk_manifest_phys()) {
		list_for_each_entry(req_dev, requested_devices, list) {
			u8 devfn = PCI_DEVFN(req_dev->slot, req_dev->func);

			if (!mk_of_pci_free(req_dev->domain, req_dev->bus, devfn)) {
				pr_err("PCI device %04x:%02x:%02x.%x is not this kernel's to lend, or a driver has it\n",
				       req_dev->domain, req_dev->bus, req_dev->slot,
				       req_dev->func);
				not_found++;
			}
		}
		if (not_found)
			return -ENOENT;
		list_for_each_entry(req_dev, requested_devices, list) {
			int ret = mk_of_pci_lend(instance, req_dev->domain, req_dev->bus,
						 PCI_DEVFN(req_dev->slot, req_dev->func));

			if (ret)
				return ret;
			transferred++;
		}
		instance->pci_devices_valid = true;
		pr_info("Lent %d PCI devices to instance %d (%s)\n",
			transferred, instance->id, instance->name);
		return 0;
	}

	if (!mk_self || !mk_self->pci_devices_valid) {
		pr_err("No self instance or PCI devices not initialized\n");
		return -EINVAL;
	}

	list_for_each_entry(req_dev, requested_devices, list) {
		found = false;
		list_for_each_entry(self_dev, &mk_self->pci_devices, list) {
			if (self_dev->vendor == req_dev->vendor &&
			    self_dev->device == req_dev->device &&
			    self_dev->domain == req_dev->domain &&
			    self_dev->bus == req_dev->bus &&
			    self_dev->slot == req_dev->slot &&
			    self_dev->func == req_dev->func) {
				found = true;
				break;
			}
		}
		if (!found) {
			pr_err("PCI device %04x:%04x@%04x:%02x:%02x.%x not available in root pool\n",
			       req_dev->vendor, req_dev->device, req_dev->domain,
			       req_dev->bus, req_dev->slot, req_dev->func);
			not_found++;
		}
	}

	if (not_found > 0) {
		pr_err("Instance %d (%s): %d PCI devices not available\n",
		       instance->id, instance->name, not_found);
		return -ENOENT;
	}

	list_for_each_entry(req_dev, requested_devices, list) {
		list_for_each_entry_safe(self_dev, tmp, &mk_self->pci_devices, list) {
			if (self_dev->vendor == req_dev->vendor &&
			    self_dev->device == req_dev->device &&
			    self_dev->domain == req_dev->domain &&
			    self_dev->bus == req_dev->bus &&
			    self_dev->slot == req_dev->slot &&
			    self_dev->func == req_dev->func) {

				list_del(&self_dev->list);
				list_add_tail(&self_dev->list, &instance->pci_devices);
				mk_self->pci_device_count--;
				instance->pci_device_count++;
				transferred++;

				pr_debug("Transferred PCI device %04x:%04x@%04x:%02x:%02x.%x to instance %d\n",
					 self_dev->vendor, self_dev->device, self_dev->domain,
					 self_dev->bus, self_dev->slot, self_dev->func,
					 instance->id);
				break;
			}
		}
	}

	instance->pci_devices_valid = true;
	pr_info("Transferred %d PCI devices from root to instance %d (%s), root pool remaining: %d devices\n",
		transferred, instance->id, instance->name, mk_self->pci_device_count);

	return 0;
}

static int mk_instance_reserve_pci_devices(struct mk_instance *instance,
					   const struct mk_dt_config *config)
{
	if (!config->pci_devices_valid || config->pci_device_count == 0) {
		instance->pci_devices_valid = true;
		instance->pci_device_count = 0;
		pr_debug("No PCI devices to reserve for instance %d (%s)\n",
			 instance->id, instance->name);
		return 0;
	}

	return mk_instance_transfer_pci_devices(instance,
						&config->pci_devices,
						config->pci_device_count);
}

static int mk_instance_transfer_platform_devices(struct mk_instance *instance,
						 const struct list_head *requested_devices,
						 int requested_count)
{
	struct mk_platform_device *req_dev, *self_dev, *tmp;
	int transferred = 0;
	int not_found = 0;
	bool found;

	if (!mk_self || !mk_self->platform_devices_valid) {
		pr_err("No self instance or platform devices not initialized\n");
		return -EINVAL;
	}

	if (requested_count == 0 || list_empty(requested_devices)) {
		pr_info("No platform devices requested for instance %d (%s)\n",
			instance->id, instance->name);
		instance->platform_devices_valid = true;
		return 0;
	}

	list_for_each_entry(req_dev, requested_devices, list) {
		found = false;
		list_for_each_entry(self_dev, &mk_self->platform_devices, list) {
			if (strcmp(self_dev->name, req_dev->name) == 0) {
				found = true;
				break;
			}
		}
		if (!found) {
			pr_err("Platform device '%s' not available in root pool\n",
			       req_dev->name);
			not_found++;
		}
	}

	if (not_found > 0) {
		pr_err("Instance %d (%s): %d platform devices not available\n",
		       instance->id, instance->name, not_found);
		return -ENOENT;
	}

	list_for_each_entry(req_dev, requested_devices, list) {
		list_for_each_entry_safe(self_dev, tmp, &mk_self->platform_devices, list) {
			if (strcmp(self_dev->name, req_dev->name) == 0) {
				list_del(&self_dev->list);
				list_add_tail(&self_dev->list, &instance->platform_devices);
				mk_self->platform_device_count--;
				instance->platform_device_count++;
				transferred++;

				pr_debug("Transferred platform device '%s' to instance %d\n",
					 self_dev->name, instance->id);
				break;
			}
		}
	}

	instance->platform_devices_valid = true;
	pr_info("Transferred %d platform devices from root to instance %d (%s), root pool remaining: %d devices\n",
		transferred, instance->id, instance->name, mk_self->platform_device_count);

	return 0;
}

static int mk_instance_reserve_platform_devices(struct mk_instance *instance,
						const struct mk_dt_config *config)
{
	if (!config->platform_devices_valid || config->platform_device_count == 0) {
		instance->platform_devices_valid = true;
		instance->platform_device_count = 0;
		pr_debug("No platform devices to reserve for instance %d (%s)\n",
			 instance->id, instance->name);
		return 0;
	}

	return mk_instance_transfer_platform_devices(instance,
						     &config->platform_devices,
						     config->platform_device_count);
}

static int mk_instance_reserve_virtio_devices(struct mk_instance *instance,
					      const struct mk_dt_config *config)
{
	struct mk_virtio_dev *vdev;

	list_for_each_entry(vdev, &config->virtio_devices, list) {
		struct mk_virtio_dev *copy = kmemdup(vdev, sizeof(*vdev), GFP_KERNEL);

		if (!copy)
			return -ENOMEM;
		INIT_LIST_HEAD(&copy->list);
		list_add_tail(&copy->list, &instance->virtio_devices);
		instance->virtio_device_count++;
	}
	if (!instance->virtio_device_count)
		return 0;
	return mk_virtio_table_alloc(instance);
}

/**
 * mk_instance_add_pci_device - Add a single PCI device to an instance
 * @instance: Target instance
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Transfers a single PCI device from self instance to the specified instance.
 * Used for dynamic PCI device hotplug to non-running instances.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_instance_add_pci_device(struct mk_instance *instance,
			       u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *self_dev, *tmp;
	u8 slot = PCI_SLOT(devfn);
	u8 func = PCI_FUNC(devfn);

	if (mk_manifest_phys()) {
		int ret = mk_of_pci_lend(instance, domain, bus, devfn);

		if (ret)
			pr_err("PCI device %04x:%02x:%02x.%x is not this kernel's to lend\n",
			       domain, bus, slot, func);
		else
			pr_info("Lent PCI device %04x:%02x:%02x.%x to instance %d\n",
				domain, bus, slot, func, instance->id);
		return ret;
	}

	if (!mk_self || !mk_self->pci_devices_valid) {
		pr_err("No self instance or PCI devices not initialized\n");
		return -EINVAL;
	}

	list_for_each_entry_safe(self_dev, tmp, &mk_self->pci_devices, list) {
		if (self_dev->domain == domain &&
		    self_dev->bus == bus &&
		    self_dev->slot == slot &&
		    self_dev->func == func) {

			list_del(&self_dev->list);
			list_add_tail(&self_dev->list, &instance->pci_devices);
			mk_self->pci_device_count--;
			instance->pci_device_count++;
			instance->pci_devices_valid = true;

			pr_info("Transferred PCI device %04x:%04x@%04x:%02x:%02x.%x to instance %d\n",
				self_dev->vendor, self_dev->device, domain, bus, slot, func,
				instance->id);
			return 0;
		}
	}

	pr_err("PCI device %04x:%02x:%02x.%x not found in root pool\n",
	       domain, bus, slot, func);
	return -ENOENT;
}

/**
 * mk_instance_remove_pci_device - Remove a single PCI device from an instance
 * @instance: Target instance
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Returns a single PCI device from the specified instance back to self instance.
 * Used for dynamic PCI device hotplug from non-running instances.
 *
 * Returns: 0 on success, negative error code on failure
 */
int mk_instance_remove_pci_device(struct mk_instance *instance,
				  u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *inst_dev, *tmp;
	struct mk_pci_device *self_dev;
	u8 slot = PCI_SLOT(devfn);
	u8 func = PCI_FUNC(devfn);

	if (!instance->pci_devices_valid) {
		pr_err("Instance %d PCI devices not initialized\n", instance->id);
		return -EINVAL;
	}

	if (!mk_self) {
		pr_err("Cannot return PCI device: no self instance\n");
		return -EINVAL;
	}

	list_for_each_entry_safe(inst_dev, tmp, &instance->pci_devices, list) {
		if (inst_dev->domain == domain &&
		    inst_dev->bus == bus &&
		    inst_dev->slot == slot &&
		    inst_dev->func == func) {

			if (mk_manifest_phys()) {
				mk_of_pci_take_back(domain, bus, devfn);
				list_del(&inst_dev->list);
				kfree(inst_dev);
				instance->pci_device_count--;
				pr_info("Took PCI device %04x:%02x:%02x.%x back from instance %d\n",
					domain, bus, slot, func, instance->id);
				return 0;
			}

			self_dev = kzalloc_obj(*self_dev, GFP_KERNEL);
			if (!self_dev)
				return -ENOMEM;

			*self_dev = *inst_dev;
			INIT_LIST_HEAD(&self_dev->list);

			list_add_tail(&self_dev->list, &mk_self->pci_devices);
			mk_self->pci_device_count++;
			mk_self->pci_devices_valid = true;

			list_del(&inst_dev->list);
			kfree(inst_dev);
			instance->pci_device_count--;

			pr_info("Returned PCI device %04x:%04x@%04x:%02x:%02x.%x from instance %d to root\n",
				self_dev->vendor, self_dev->device, domain, bus, slot, func,
				instance->id);
			return 0;
		}
	}

	pr_err("PCI device %04x:%02x:%02x.%x not found in instance %d\n",
	       domain, bus, slot, func, instance->id);
	return -ENOENT;
}

/**
 * mk_root_has_pci_device - Test whether a PCI device is free in the root pool
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Returns: true when the device is listed on the self instance
 */
bool mk_root_has_pci_device(u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *self_dev;
	u8 slot = PCI_SLOT(devfn);
	u8 func = PCI_FUNC(devfn);

	if (mk_manifest_phys())
		return mk_of_pci_free(domain, bus, devfn);

	if (!mk_self || !mk_self->pci_devices_valid)
		return false;

	list_for_each_entry(self_dev, &mk_self->pci_devices, list) {
		if (self_dev->domain == domain &&
		    self_dev->bus == bus &&
		    self_dev->slot == slot &&
		    self_dev->func == func)
			return true;
	}

	return false;
}

/**
 * mk_root_pci_label - Copy the label of a PCI device free in the root pool
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @label: Buffer left untouched when the device has no label
 * @size: Size of @label
 */
void mk_root_pci_label(u16 domain, u8 bus, u8 devfn, char *label, size_t size)
{
	struct mk_pci_device *self_dev;

	if (mk_manifest_phys()) {
		mk_of_pci_label(domain, bus, devfn, label, size);
		return;
	}

	if (!mk_self || !mk_self->pci_devices_valid)
		return;

	list_for_each_entry(self_dev, &mk_self->pci_devices, list) {
		if (self_dev->domain == domain && self_dev->bus == bus &&
		    self_dev->slot == PCI_SLOT(devfn) &&
		    self_dev->func == PCI_FUNC(devfn)) {
			if (self_dev->label[0])
				strscpy(label, self_dev->label, size);
			return;
		}
	}
}

/**
 * mk_root_add_pci_device - List a PCI device as free in the root pool
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 * @label: Name the device had in this kernel, NULL or "" for none
 *
 * Returns: 0 on success, -EINVAL if there is no self instance, -EEXIST if
 * already listed, -ENODEV if the device does not exist, -ENOMEM on allocation
 * failure
 */
int mk_root_add_pci_device(u16 domain, u8 bus, u8 devfn, const char *label)
{
	struct mk_pci_device *self_dev;
	struct pci_dev *pdev;

	if (!mk_self)
		return -EINVAL;

	if (mk_root_has_pci_device(domain, bus, devfn))
		return -EEXIST;

	pdev = pci_get_domain_bus_and_slot(domain, bus, devfn);
	if (!pdev)
		return -ENODEV;

	self_dev = kzalloc_obj(*self_dev, GFP_KERNEL);
	if (!self_dev) {
		pci_dev_put(pdev);
		return -ENOMEM;
	}

	self_dev->domain = domain;
	self_dev->bus = bus;
	self_dev->slot = PCI_SLOT(devfn);
	self_dev->func = PCI_FUNC(devfn);
	self_dev->vendor = pdev->vendor;
	self_dev->device = pdev->device;
	if (label)
		strscpy(self_dev->label, label, sizeof(self_dev->label));
	INIT_LIST_HEAD(&self_dev->list);
	pci_dev_put(pdev);

	list_add_tail(&self_dev->list, &mk_self->pci_devices);
	mk_self->pci_device_count++;
	mk_self->pci_devices_valid = true;

	pr_info("PCI device %04x:%04x@%04x:%02x:%02x.%x is free in the root pool\n",
		self_dev->vendor, self_dev->device, domain, bus,
		self_dev->slot, self_dev->func);
	return 0;
}

/**
 * mk_root_del_pci_device - Drop a PCI device from the root pool list
 * @domain: PCI domain
 * @bus: PCI bus
 * @devfn: PCI device and function (combined)
 *
 * Returns: 0 on success, -ENOENT if the device is not listed
 */
int mk_root_del_pci_device(u16 domain, u8 bus, u8 devfn)
{
	struct mk_pci_device *self_dev, *tmp;
	u8 slot = PCI_SLOT(devfn);
	u8 func = PCI_FUNC(devfn);

	if (!mk_self || !mk_self->pci_devices_valid)
		return -ENOENT;

	list_for_each_entry_safe(self_dev, tmp, &mk_self->pci_devices, list) {
		if (self_dev->domain == domain &&
		    self_dev->bus == bus &&
		    self_dev->slot == slot &&
		    self_dev->func == func) {
			list_del(&self_dev->list);
			kfree(self_dev);
			mk_self->pci_device_count--;
			return 0;
		}
	}

	return -ENOENT;
}

/**
 * Memory management functions for instances
 */

static int mk_instance_transfer_memory(struct mk_instance *instance, u64 size,
				       int node)
{
	struct gen_pool *pool;
	struct gen_pool_chunk *chunk;
	struct mk_memory_region *region;
	struct resource *parent;
	size_t available;
	int ret = 0;
	int region_num = 0;

	if (size == 0) {
		pr_info("No memory requested for instance %d (%s)\n",
			instance->id, instance->name);
		return 0;
	}

	if (!mk_self) {
		pr_err("No self instance - cannot transfer memory\n");
		return -EINVAL;
	}

	available = mk_pool_avail_bytes();

	if (size > available) {
		pr_err("Requested memory (0x%llx) exceeds available pool (0x%zx)\n",
		       size, available);
		return -ENOMEM;
	}

	instance->instance_pool = multikernel_create_instance_pool(instance->id,
								   size,
								   PAGE_SHIFT,
								   node);
	if (!instance->instance_pool) {
		pr_err("Failed to create instance pool for instance %d (%s)\n",
		       instance->id, instance->name);
		return -ENOMEM;
	}

	instance->pool_size = size;
	pool = (struct gen_pool *)instance->instance_pool;

	list_for_each_entry(chunk, &pool->chunks, next_chunk) {
		resource_size_t chunk_size = chunk->end_addr - chunk->start_addr + 1;

		region = kzalloc(sizeof(*region), GFP_KERNEL);
		if (!region) {
			pr_err("Failed to allocate memory region structure\n");
			ret = -ENOMEM;
			goto cleanup;
		}

		region->res.name = kasprintf(GFP_KERNEL, "mk-instance-%d-%s-region-%d",
					     instance->id, instance->name, region_num);
		if (!region->res.name) {
			kfree(region);
			ret = -ENOMEM;
			goto cleanup;
		}

		region->res.start = chunk->start_addr;
		region->res.end = chunk->end_addr;
		region->res.flags = IORESOURCE_MEM | IORESOURCE_BUSY;

		parent = mk_pool_chunk_resource(chunk->start_addr);
		ret = parent ? insert_resource(parent, &region->res) : -ENODEV;
		if (ret) {
			pr_err("Failed to insert resource for instance %d region %d: %d\n",
			       instance->id, region_num, ret);
			kfree(region->res.name);
			kfree(region);
			goto cleanup;
		}

		INIT_LIST_HEAD(&region->list);
		list_add_tail(&region->list, &instance->memory_regions);
		instance->region_count++;
		region_num++;

		pr_debug("Created region %d for instance %d: 0x%llx-0x%llx (%llu bytes)\n",
			 region_num - 1, instance->id,
			 (unsigned long long)region->res.start,
			 (unsigned long long)region->res.end,
			 chunk_size);
	}

	pr_info("Transferred 0x%llx bytes from root to instance %d (%s)\n",
		size, instance->id, instance->name);

	pr_info("Created instance pool %d: %d chunks, total size=%zu bytes\n",
		instance->id, instance->region_count, instance->pool_size);

	return 0;

cleanup:
	/* The chunks no region took yet; the rest go back with their regions */
	list_for_each_entry_from(chunk, &pool->chunks, next_chunk)
		multikernel_free(chunk->start_addr,
				 chunk->end_addr - chunk->start_addr + 1);
	mk_instance_free_memory(instance);
	return ret;
}

static int mk_instance_reserve_memory(struct mk_instance *instance,
				      const struct mk_dt_config *config)
{
	return mk_instance_transfer_memory(instance, config->memory_size,
					   config->numa_node);
}

/**
 * mk_instance_free_memory() - Free all reserved memory regions
 * @instance: Instance to free memory for
 *
 * Returns all reserved memory regions back to the multikernel pool, making
 * them available for future instance allocations (including mk_self), and
 * removes them from the resource hierarchy.
 */
void mk_instance_free_memory(struct mk_instance *instance)
{
	struct mk_memory_region *region, *tmp;
	bool give_back = true;
	u64 total_freed = 0;

	if (!instance)
		return;

	/*
	 * The arch's boot structures are all carved from the control block,
	 * so they are returned to the pool as one allocation rather than
	 * individually. Freeing them piecemeal would punch holes in the
	 * block's bitmap and leave the rest of it allocated. Every CPU the
	 * instance started has to be parked first.
	 */
	if (instance->instance_pool && mk_instance_release_spawn_state(instance)) {
		/*
		 * A CPU never parked: it may still run this instance's
		 * kernel. Handing the memory back would let the next
		 * instance overwrite code a CPU is running, so leak all of
		 * it instead.
		 */
		pr_err("Instance %d (%s): leaking its %zu byte pool, a lost CPU still parks in it\n",
		       instance->id, instance->name, instance->pool_size);
		give_back = false;
	} else if (instance->ctrl_va) {
		mk_pool_unmap(instance->ctrl_phys, MK_CTRL_BLOCK_SIZE);
		mk_instance_mem_free(instance, instance->ctrl_va, MK_CTRL_BLOCK_SIZE);
		instance->ctrl_va = NULL;
		instance->ctrl_phys = 0;
		instance->ctrl_used = 0;
	}

	list_for_each_entry_safe(region, tmp, &instance->memory_regions, list) {
		u64 region_size = resource_size(&region->res);

		list_del(&region->list);
		if (region->res.parent)
			remove_resource(&region->res);
		if (give_back)
			multikernel_free(region->res.start, region_size);
		kfree(region->res.name);
		kfree(region);

		total_freed += region_size;
	}
	instance->region_count = 0;

	if (give_back && instance->instance_pool) {
		pr_info("Returned 0x%llx bytes from instance %d (%s) back to multikernel pool\n",
			total_freed, instance->id, instance->name);
		multikernel_destroy_instance_pool(instance->instance_pool);
	}
	instance->instance_pool = NULL;
	instance->pool_size = 0;
}

/**
 * mk_instance_reserve_resources() - Reserve memory and CPU resources for an instance
 * @instance: Instance to reserve resources for
 * @config: Device tree configuration with memory regions and CPU assignment
 *
 * Reserves all memory regions specified in the device tree configuration,
 * makes them children of their pool chunks, and copies CPU assignment.
 *
 * Returns 0 on success, negative error code on failure.
 */
int mk_instance_reserve_resources(struct mk_instance *instance,
			       const struct mk_dt_config *config)
{
	int ret;

	if (!config || !instance) {
		pr_err("Invalid parameters to mk_instance_reserve_resources\n");
		return -EINVAL;
	}

	/* Free any existing memory regions first */
	mk_instance_free_memory(instance);

	/* Reserve memory regions */
	ret = mk_instance_reserve_memory(instance, config);
	if (ret) {
		pr_err("Failed to reserve memory regions for instance %d (%s): %d\n",
		       instance->id, instance->name, ret);
		return ret;
	}

	/* Reserve CPU resources */
	ret = mk_instance_reserve_cpus(instance, config);
	if (ret) {
		pr_err("Failed to reserve CPU resources for instance %d (%s): %d\n",
		       instance->id, instance->name, ret);
		/* Don't fail the whole operation for CPU reservation failure */
		pr_warn("Continuing without CPU assignment\n");
	}

	/* Reserve PCI device resources */
	ret = mk_instance_reserve_pci_devices(instance, config);
	if (ret) {
		pr_err("Failed to reserve PCI device resources for instance %d (%s): %d\n",
		       instance->id, instance->name, ret);
		/* Don't fail the whole operation for PCI reservation failure */
		pr_warn("Continuing without PCI device assignment\n");
	}

	/* Reserve platform device resources */
	ret = mk_instance_reserve_platform_devices(instance, config);
	if (ret) {
		pr_err("Failed to reserve platform device resources for instance %d (%s): %d\n",
		       instance->id, instance->name, ret);
		/* Don't fail the whole operation for platform reservation failure */
		pr_warn("Continuing without platform device assignment\n");
	}

	ret = mk_instance_reserve_virtio_devices(instance, config);
	if (ret) {
		pr_err("Failed to reserve virtio devices for instance %d (%s): %d\n",
		       instance->id, instance->name, ret);
		return ret;
	}

	return 0;
}

/**
 * Per-instance memory pool management
 */

/**
 * mk_instance_ctrl_alloc() - Allocate from the instance control block
 * @instance: Instance to allocate from
 * @size: Allocation size
 * @align: Required alignment
 *
 * The arch's boot structures (spawn context, trampolines, park area) live
 * in instance memory, which the spawn kernel sees as RAM. They are carved
 * from one contiguous block so the spawn kernel can reserve it from its
 * allocator with a single entry; otherwise its page allocator recycles them
 * while it runs, and the CPUs have nothing valid left to park on when it
 * shuts down.
 *
 * The block lives as long as the instance; individual allocations are never
 * freed, since all of them are reused across re-spawns anyway.
 */
void *mk_instance_ctrl_alloc(struct mk_instance *instance, size_t size,
			     size_t align)
{
	size_t off;

	if (!instance)
		return NULL;

	if (!instance->ctrl_va) {
		void *va = mk_instance_mem_alloc(instance, MK_CTRL_BLOCK_SIZE,
					     PAGE_SIZE);

		if (!va) {
			pr_err("Failed to allocate control block for instance %d\n",
			       instance->id);
			return NULL;
		}
		if (mk_pool_map(virt_to_phys(va), MK_CTRL_BLOCK_SIZE)) {
			mk_instance_mem_free(instance, va, MK_CTRL_BLOCK_SIZE);
			return NULL;
		}

		memset(va, 0, MK_CTRL_BLOCK_SIZE);
		instance->ctrl_va = va;
		instance->ctrl_phys = virt_to_phys(va);
		instance->ctrl_used = 0;
	}

	off = ALIGN(instance->ctrl_used, align);
	if (off + size > MK_CTRL_BLOCK_SIZE) {
		pr_err("Instance %d control block exhausted (%zu used, %zu requested)\n",
		       instance->id, instance->ctrl_used, size);
		return NULL;
	}

	instance->ctrl_used = off + size;
	return instance->ctrl_va + off;
}

static void *mk_instance_mem_alloc_range(struct mk_instance *instance, size_t size,
					 size_t align, phys_addr_t min, phys_addr_t max)
{
	phys_addr_t phys_addr;
	void *virt_addr;

	if (!instance || !instance->instance_pool) {
		pr_debug("%s: instance %p has no pool\n", __func__, instance);
		return NULL;
	}

	scoped_guard(mutex, &instance->pool_lock)
		phys_addr = multikernel_instance_alloc(instance->instance_pool, size, align,
						       min, max);
	if (!phys_addr) {
		pr_debug("Failed to allocate %zu bytes from instance pool (align=0x%zx)\n", size, align);
		return NULL;
	}

	virt_addr = phys_to_virt(phys_addr);
	if (!virt_addr) {
		pr_err("Failed to map instance memory at 0x%llx\n", (unsigned long long)phys_addr);
		multikernel_instance_free(instance->instance_pool, phys_addr, size);
		return NULL;
	}

	return virt_addr;
}

/**
 * mk_instance_mem_alloc() - Allocate memory from instance pool
 * @instance: Instance to allocate from
 * @size: Size to allocate
 * @align: Alignment requirement (must be power of 2)
 *
 * Returns virtual address of allocated memory, or NULL on failure.
 * The returned address is a direct-mapped kernel virtual address,
 * which can be converted back to physical using virt_to_phys().
 */
void *mk_instance_mem_alloc(struct mk_instance *instance, size_t size, size_t align)
{
	return mk_instance_mem_alloc_range(instance, size, align, 0, PHYS_ADDR_MAX);
}

/**
 * mk_instance_mem_free() - Free memory back to instance pool
 * @instance: Instance to free to
 * @virt_addr: Virtual address to free
 * @size: Size to free
 */
void mk_instance_mem_free(struct mk_instance *instance, void *virt_addr, size_t size)
{
	phys_addr_t phys_addr;

	if (!instance || !instance->instance_pool || !virt_addr)
		return;

	phys_addr = virt_to_phys(virt_addr);
	multikernel_instance_free(instance->instance_pool, phys_addr, size);
}

/**
 * Kimage-based memory pool access functions
 *
 * These provide convenient wrappers for accessing instance memory pools
 * through the kimage structure, commonly used in kexec code paths.
 */

/**
 * mk_kimage_alloc() - Allocate memory from kimage's instance pool
 * @image: kimage with associated mk_instance
 * @size: Size to allocate
 * @align: Alignment requirement (must be power of 2)
 * @min: Lowest physical address the allocation may start at
 * @max: Highest physical address the allocation may end at
 *
 * Returns virtual address of allocated memory, or NULL on failure.
 */
void *mk_kimage_alloc(struct kimage *image, size_t size, size_t align,
		      phys_addr_t min, phys_addr_t max)
{
	return mk_instance_mem_alloc_range(image->mk_instance, size, align, min, max);
}

/**
 * mk_kimage_free() - Free memory back to kimage's instance pool
 * @image: kimage with associated mk_instance
 * @virt_addr: Virtual address to free
 * @size: Size to free
 */
void mk_kimage_free(struct kimage *image, void *virt_addr, size_t size)
{
	mk_instance_mem_free(image->mk_instance, virt_addr, size);
}

/*
 * Instance Shutdown
 *
 * Two shutdown methods are provided:
 *
 * 1. Graceful shutdown (MK_SYS_SHUTDOWN via MULTIKERNEL_VECTOR):
 *    - Host sends shutdown message to spawn kernel
 *    - Spawn kernel receives message, sends ACK while still able to communicate
 *    - Spawn kernel parks all its CPUs in the pool wait loop
 *    - Works when spawn kernel is responsive
 *
 * 2. Forcible shutdown (NMI-based, mk_instance_force_halt):
 *    - Host sets shutdown flag in shared memory for target CPUs
 *    - Host sends NMI directly to spawn CPUs, and sees each of them park
 *    - NMI handler checks shared memory marker and stops if flagged
 *    - Works when spawn kernel is stuck or crashed
 */

struct mk_shutdown_work {
	struct work_struct work;
	u32 flags;
};


/*
 * Notify the parent that this kernel is going down, while messaging
 * still works, then park every CPU in the pool wait loop. The subtype
 * distinguishes a reply to a host-requested shutdown (SHUTDOWN_ACK)
 * from a voluntary halt the parent never asked for (HALTED); both mean
 * "my CPUs are about to park on my context".
 */
static void __noreturn mk_notify_down_and_park(u32 subtype)
{
	struct mk_instance *host = READ_ONCE(host_instance);
	struct mk_resource_ack ack;

	ack.operation = MK_SYS_SHUTDOWN;
	ack.result = 0;
	ack.resource_id = mk_self->id;

	if (host)
		mk_send_message_to(host, MK_MSG_SYSTEM, subtype, &ack,
				   sizeof(ack));

	pr_info("Multikernel instance %d shutting down\n", mk_self->id);

	/*
	 * Enter pool state: every CPU parks where the host can re-spawn
	 * it later. Use wait=0 since mk_arch_enter_pool_state() never returns.
	 */
	smp_call_function(mk_arch_enter_pool_state, NULL, 0);
	mk_arch_enter_pool_state(NULL);
}

/* Set once the parent has asked this kernel to shut down */
static int mk_halt_requested;

static bool mk_host_is_fenced;

/**
 * mk_halt_to_pool - Halt this spawn kernel, returning its CPUs to the pool
 *
 * Called from the spawn kernel's machine halt path, once its devices are
 * shut down. A halt the parent asked for is answered as such. A voluntary
 * exit cannot stay contained in this kernel: the parent owns the
 * instance's lifecycle, and without notice it would consider the instance
 * running forever. Send the parent a HALTED event. Then park every CPU in
 * the pool wait loop.
 */
void __noreturn mk_halt_to_pool(void)
{
	if (READ_ONCE(mk_halt_requested))
		mk_notify_down_and_park(MK_SYS_SHUTDOWN_ACK);
	mk_notify_down_and_park(MK_SYS_HALTED);
}

/* As reboot(2) halts, so that this kernel's drivers shut their devices down */
static void mk_shutdown_work_fn(struct work_struct *work)
{
	struct mk_shutdown_work *sw = container_of(work, struct mk_shutdown_work, work);

	kfree(sw);

	/* Only the first request is answered, the halt it starts answers it */
	if (xchg(&mk_halt_requested, 1))
		return;

	mutex_lock(&system_transition_mutex);
	kernel_halt();
}

/*
 * Mark a halted instance re-spawnable. No wakeups are published here:
 * the instance's CPUs may still be on their way to the park loop, and
 * poking its context while its (old or next) kernel also publishes on
 * it corrupts the single-producer mailbox. The kexec path confirms the
 * CPUs are parked before it rewrites the image.
 */
static void mk_instance_settle_halted(struct mk_instance *instance)
{
	pr_info("Instance %d (%s) halted, CPUs parking in pool\n",
		instance->id, instance->name);
	/* Not at the next boot: a backend may set its device up again before then */
	mk_virtio_table_reset(instance);
	mk_instance_fence_devices(instance);
	mk_instance_set_state(instance, MK_STATE_LOADED);
	mk_instance_notify_stopped(instance);
}

struct mk_halted_work {
	struct work_struct work;
	int instance_id;
};

static void mk_halted_work_fn(struct work_struct *work)
{
	struct mk_halted_work *aw =
		container_of(work, struct mk_halted_work, work);
	struct mk_instance *instance;

	instance = mk_instance_find(aw->instance_id);
	if (instance) {
		mk_instance_settle_halted(instance);
		mk_instance_put(instance);
	} else {
		pr_warn("Shutdown ACK from unknown instance %d\n",
			aw->instance_id);
	}

	kfree(aw);
}

/*
 * Settle an instance that halted with nobody waiting for it. Deferred to a
 * workqueue because instance lookup takes a mutex and the CPUs still need
 * time to reach the park loop, while the notice arrives in IPI context.
 */
static void mk_settle_halted_later(struct mk_instance *instance)
{
	struct mk_halted_work *aw;

	aw = kmalloc_obj(*aw, GFP_ATOMIC);
	if (!aw)
		return;

	INIT_WORK(&aw->work, mk_halted_work_fn);
	aw->instance_id = instance->id;
	schedule_work(&aw->work);
}

/*
 * A kernel may only report its own halt. It is told apart by the ring the
 * notice came in on, not by the ID it wrote into the notice: the notice
 * stays in memory the sender can still write, so act on from->id only.
 */
static bool mk_halt_notice_from(struct mk_instance *from,
				struct mk_resource_ack *ack)
{
	u64 id = READ_ONCE(ack->resource_id);

	if (from != host_instance && id == from->id)
		return true;

	pr_warn_ratelimited("Instance %d reported the halt of instance %llu, ignored\n",
			    from->id, id);
	return false;
}

static void mk_system_msg_handler(struct mk_instance *from, u32 msg_type, u32 subtype,
				  void *payload, u32 payload_len, void *ctx)
{
	if (msg_type != MK_MSG_SYSTEM)
		return;

	switch (subtype) {
	case MK_SYS_SHUTDOWN: {
		struct mk_shutdown_payload *req = payload;
		struct mk_shutdown_work *sw;

		if (payload_len < sizeof(*req))
			return;

		/* Only the kernel that spawned this one may stop it */
		if (from != host_instance) {
			pr_warn("Shutdown requested by instance %d, which did not spawn this kernel\n",
				from->id);
			return;
		}

		pr_info("Shutdown requested by the host\n");

		sw = kmalloc(sizeof(*sw), GFP_ATOMIC);
		if (!sw)
			return;

		INIT_WORK(&sw->work, mk_shutdown_work_fn);
		sw->flags = req->flags;
		schedule_work(&sw->work);
		break;
	}
	case MK_SYS_SHUTDOWN_ACK: {
		struct mk_resource_ack *ack = payload;

		if (payload_len < sizeof(*ack))
			return;
		if (!mk_halt_notice_from(from, ack))
			return;
		/*
		 * Reply to a shutdown this kernel requested: wake the
		 * requester, which waits for the instance's CPUs to park
		 * and settles its state itself. A requester that did not
		 * wait, or gave up, left that to this handler.
		 */
		if (!mk_msg_pending_complete(MK_MSG_SYSTEM, MK_SYS_SHUTDOWN,
					     from->id, ack->result))
			mk_settle_halted_later(from);
		break;
	}
	case MK_SYS_HALTED: {
		struct mk_resource_ack *ack = payload;

		if (payload_len < sizeof(*ack))
			return;
		if (!mk_halt_notice_from(from, ack))
			return;

		/* The instance halted itself; nobody is waiting on it */
		mk_settle_halted_later(from);
		break;
	}
	default:
		break;
	}
}

/**
 * mk_instance_halt - Graceful shutdown of a multikernel instance
 * @instance: Instance to halt
 * @timeout_ms: How long to wait for it, 0 to only ask
 *
 * Sends a shutdown message to the spawn kernel, which stops its own CPUs,
 * and waits for the acknowledgment. The timeout bounds the wait and nothing
 * else: a request that was sent stays in effect, and the instance is
 * settled whenever its acknowledgment arrives.
 *
 * Use when: The spawn kernel is responsive and able to process messages.
 *
 * Returns: 0 if the instance halted, was asked to with no wait, or was not
 * running in the first place; -ETIMEDOUT if it is still running, -EINTR if
 * a signal ended the wait; another negative error code if it could not be
 * asked.
 */
int mk_instance_halt(struct mk_instance *instance, unsigned int timeout_ms)
{
	struct mk_shutdown_payload payload;
	struct mk_pending_msg *pending = NULL;
	int ret;

	if (instance == mk_self)
		return -EINVAL;

	if (READ_ONCE(instance->state) != MK_STATE_ACTIVE)
		return 0;

	payload.flags = MK_SHUTDOWN_GRACEFUL;
	payload.sender_instance_id = mk_self->id;

	if (timeout_ms) {
		pending = mk_msg_pending_add(MK_MSG_SYSTEM, MK_SYS_SHUTDOWN,
					     instance->id);
		if (!pending)
			return -ENOMEM;
	}

	ret = mk_send_message_to(instance, MK_MSG_SYSTEM, MK_SYS_SHUTDOWN,
				 &payload, sizeof(payload));
	if (ret < 0) {
		if (pending)
			mk_msg_pending_wait(pending, 0);
		return ret;
	}
	if (!pending)
		return 0;

	ret = mk_msg_pending_wait_interruptible(pending, timeout_ms);
	if (ret == 0) {
		if (mk_instance_confirm_parked(instance))
			pr_warn("Multikernel instance %d halted with CPUs unaccounted for\n",
				instance->id);

		mk_instance_settle_halted(instance);
		pr_info("Multikernel instance %d halted (graceful)\n",
			instance->id);
	}

	return ret;
}

/**
 * mk_instance_force_halt - Forcible shutdown of a multikernel instance via NMI
 * @instance: Instance to halt
 *
 * Forces a spawn kernel's CPUs to stop by arming the force-halt marker
 * in the instance's shared IPI area and sending NMIs directly to each
 * CPU. The NMI handler tests the marker and parks the CPU in the pool.
 * The instance is stopped either way; a CPU that is not seen parked
 * keeps it loaded until a repeat reaches it.
 *
 * No message is queued and no doorbell is rung: a ring message is
 * consumed by the instance's ordinary interrupt path, which on a
 * responsive kernel races the NMIs for it and can leave them with
 * nothing to act on. The marker is host-owned and survives until the
 * instance is re-executed, so the NMIs act on it regardless of timing.
 *
 * Use when: The spawn kernel is stuck/crashed and not responding to graceful
 * shutdown, or when graceful shutdown has failed. May be repeated: an
 * already-halted instance absorbs the NMIs in the park loop, so a rerun
 * only rescues CPUs an earlier halt missed.
 *
 * Returns: 0 once every CPU is parked, -ETIMEDOUT if one never did, another
 * negative error code if the instance cannot be force halted
 */
/*
 * Build the set of physical CPUs a fence should NMI. We do not know the
 * split between the host's own CPUs and its free pool, and do not need
 * to: every CPU this kernel does not own is a target, and one already
 * parked in the pool absorbs the extra NMI harmlessly.
 */
static int mk_fence_targets(struct mk_cpu_set *targets)
{
	int cpu;

	for_each_possible_cpu(cpu) {
		mk_phys_cpu_t phys = arch_cpu_physical_id(cpu);
		int ret;

		if (mk_cpu_set_contains(mk_self->cpus, phys))
			continue;
		ret = mk_cpu_set_add(targets, phys);
		if (ret)
			return ret;
	}
	return 0;
}

/*
 * Stop CPUs that run the kernel of @instance, one at a time. One that
 * never parks may still run it: -ETIMEDOUT, and the caller does not go on
 * as if that kernel were gone.
 */
static int mk_fence_cpus(struct mk_instance *instance,
			 const struct mk_cpu_set *targets)
{
	ktime_t start = ktime_get();
	mk_phys_cpu_t phys;
	unsigned int i;
	int missing = 0;

	mk_cpu_set_for_each(i, phys, targets) {
		if (mk_arch_fence_cpu(instance, phys)) {
			pr_err("Instance %d: CPU 0x%llx never parked\n",
			       instance->id, phys);
			missing++;
		}
	}

	if (missing) {
		pr_err("Instance %d: %d of %u CPUs never parked\n",
		       instance->id, missing, mk_cpu_set_count(targets));
		return -ETIMEDOUT;
	}
	pr_info("Instance %d: %u CPUs confirmed parked in %lld ms\n",
		instance->id, mk_cpu_set_count(targets),
		ktime_ms_delta(ktime_get(), start));
	return 0;
}

static bool mk_panic_parks __ro_after_init;

/*
 * A panicked spawn spinning in the panic loop holds its CPUs hostage.
 * "Reboot on panic" parks them while there is a host, which it also
 * notifies, so make it the default; the panic output has already been
 * flushed to the console by then.
 */
static int __init mk_spawn_panic_init(void)
{
	if (mk_spawned() && !panic_timeout) {
		panic_timeout = -1;
		mk_panic_parks = true;
	}
	return 0;
}
core_initcall(mk_spawn_panic_init);

/*
 * A fenced host is gone for good, which leaves this kernel the root of
 * the machine: everything that follows from that is done here. This
 * kernel takes ID 0, as a host booted there has it, and the host leaves
 * the instance namespace and host_instance. The record itself is never
 * freed: a reader that loaded host_instance just before may still send
 * to it, which the silent host then never answers.
 */
static void mk_promote(struct mk_instance *host)
{
	struct kernfs_node *host_kn, *self_kn;
	int old_id;

	mk_fault_publish();
	mk_pcifront_host_fenced();
	mk_instance_set_state(host, MK_STATE_FENCED);
	mk_arch_promote();
	/* With an armed successor of its own, a panic here is its cue, not a reset */
	if (mk_panic_parks && panic_timeout == -1)
		panic_timeout = 0;
	/* While the host still has the ID its connections were made to */
	mk_instance_notify_stopped(host);

	mutex_lock(&mk_instance_mutex);
	old_id = mk_self->id;
	list_del_init(&host->list);
	idr_replace(&mk_instance_idr, mk_self, 0);
	idr_remove(&mk_instance_idr, old_id);
	WRITE_ONCE(mk_self->id, 0);
	host_kn = host->kn;
	host->kn = NULL;
	self_kn = mk_self->kn;
	mk_self->kn = NULL;
	WRITE_ONCE(mk_host_is_fenced, true);
	WRITE_ONCE(host_instance, NULL);
	mutex_unlock(&mk_instance_mutex);

	mk_instance_remove_dir(host, host_kn);
	mk_instance_remove_dir(mk_self, self_kn);

	pr_info("Host fenced: this kernel (was instance %d) is now instance 0\n",
		old_id);
}

int mk_instance_force_halt(struct mk_instance *instance)
{
	int mk_id = instance->id;
	int ret;

	if (instance == mk_self || instance == host_instance) {
		pr_err("Cannot force halt this kernel or its host (id %d)\n",
		       mk_id);
		return -EINVAL;
	}

	/*
	 * LOADED is allowed for the retry case: a previous halt already
	 * settled the state, but a CPU that missed its NMI is still
	 * running the old image and kexec refuses to reload it. Without
	 * a rerun the instance is stuck for good.
	 */
	if (instance->state != MK_STATE_ACTIVE &&
	    instance->state != MK_STATE_LOADED) {
		pr_err("Instance %d not running (state=%d), nothing to force halt\n",
			mk_id, instance->state);
		return -EINVAL;
	}

	if (mk_cpu_set_empty(instance->cpus)) {
		pr_err("Instance %d: no force-halt targets\n", mk_id);
		return -EINVAL;
	}

	pr_info("Force halting multikernel instance %d via NMI\n", mk_id);

	mk_arm_force_halt(instance);

	ret = mk_fence_cpus(instance, instance->cpus);
	/* Also with a CPU left: it stays loaded, to be force halted again */
	mk_instance_settle_halted(instance);
	return ret;
}

/* The user space of this kernel has no say in the tree it booted with */
static bool mk_may_fence_host(void)
{
	u32 flags = 0;

	of_property_read_u32(of_chosen, MK_DT_FLAGS, &flags);
	return flags & MK_BOOT_MAY_FENCE;
}

/**
 * mk_fence_host - Stop the host for good and take the machine over
 * @host: The host of this kernel
 *
 * Returns 0 once this kernel is the root of the machine, -EPERM if the
 * host did not start it for that, -ETIMEDOUT if a CPU never parked, in
 * which case the fence may be repeated.
 */
int mk_fence_host(struct mk_instance *host)
{
	struct mk_cpu_set *targets;
	int ret;

	if (!mk_may_fence_host()) {
		pr_err("The host did not start this kernel to fence it\n");
		return -EPERM;
	}

	targets = mk_cpu_set_alloc();
	if (!targets)
		return -ENOMEM;
	ret = mk_fence_targets(targets);
	if (!ret && mk_cpu_set_empty(targets))
		ret = -EINVAL;
	if (ret)
		goto out;

	/*
	 * The host hears nothing more from here on, this line included: a
	 * doorbell interrupts a host CPU that is about to be stopped.
	 */
	WRITE_ONCE(host->silent, true);

	pr_info("Fencing the host via NMI\n");

	mk_arm_force_halt(host);

	ret = mk_fence_cpus(host, targets);
	if (!ret)
		mk_promote(host);
out:
	mk_cpu_set_free(targets);
	return ret;
}

/* Once a fence confirmed the host's CPUs parked; never reverts */
bool mk_host_fenced(void)
{
	return READ_ONCE(mk_host_is_fenced);
}

static int __init multikernel_init(void)
{
	int ret;

	ret = mk_messaging_init();
	if (ret < 0) {
		pr_err("Failed to initialize multikernel messaging: %d\n", ret);
		return ret;
	}

	ret = mk_register_msg_handler(MK_MSG_SYSTEM, mk_system_msg_handler, NULL);
	if (ret < 0) {
		pr_err("Failed to register system message handler: %d\n", ret);
		mk_messaging_cleanup();
		return ret;
	}

	ret = mk_hotplug_init();
	if (ret < 0) {
		pr_err("Failed to initialize multikernel hotplug: %d\n", ret);
		mk_unregister_msg_handler(MK_MSG_SYSTEM, mk_system_msg_handler);
		mk_messaging_cleanup();
		return ret;
	}

	ret = mk_kernfs_init();
	if (ret < 0) {
		pr_err("Failed to initialize multikernel sysfs interface: %d\n", ret);
		mk_hotplug_cleanup();
		mk_unregister_msg_handler(MK_MSG_SYSTEM, mk_system_msg_handler);
		mk_messaging_cleanup();
		return ret;
	}

	pr_info("Multikernel support initialized\n");
	return 0;
}

/* Initialize multikernel after core kernel subsystems are ready */
subsys_initcall(multikernel_init);
