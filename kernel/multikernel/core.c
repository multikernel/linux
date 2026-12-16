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

/* A kernel's own record borrows nothing from the pool */
static bool mk_instance_borrows(struct mk_instance *instance)
{
	return instance != mk_self && instance != host_instance;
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

	instance->manifest_phys = mk_pool_mem_zalloc(MK_MANIFEST_SIZE);
	return instance->manifest_phys ? 0 : -ENOMEM;
}

static void mk_instance_free_manifest(struct mk_instance *instance)
{
	if (!instance->manifest_phys)
		return;

	mk_pool_mem_zfree(instance->manifest_phys, MK_MANIFEST_SIZE);
	instance->manifest_phys = 0;
}

static void mk_instance_release(struct kref *kref)
{
	struct mk_instance *instance = container_of(kref, struct mk_instance, refcount);
	struct mk_resources *pool = mk_pool_resources();
	bool borrows = mk_instance_borrows(instance);

	if (borrows) {
		mk_cpus_move(&instance->res, pool, &instance->res.cpus);
		mk_platform_move(&instance->res, pool, NULL);
	}
	mk_virtio_devices_free(instance);
	mk_instance_free_memory(instance);
	if (borrows)
		mk_pci_move(&instance->res, pool, NULL);
	mk_instance_free_manifest(instance);
	mk_instance_free_ring(instance);

	mk_instance_track_dump(instance, instance->state, MK_STATE_READY);
	kfree(instance->host_tree);
	kfree(instance->framebuffer);
	kfree(instance->cmdline);
	mk_resources_free(&instance->res);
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

	instance->state = MK_STATE_READY;
	mk_resources_init(&instance->res);
	mutex_init(&instance->pool_lock);
	mutex_init(&instance->image_lock);
	INIT_LIST_HEAD(&instance->list);
	INIT_LIST_HEAD(&instance->virtio_devices);
	kref_init(&instance->refcount);

	return instance;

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
	if (!instance)
		return;

	mk_virtio_devices_free(instance);
	mk_instance_free_ring(instance);
	kfree(instance->host_tree);
	kfree(instance->framebuffer);
	mk_resources_free(&instance->res);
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
	/* Whatever the last run did not answer, this one may */
	WRITE_ONCE(instance->silent, false);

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
			has_active_spawn = true;
			break;
		}
	}
	mutex_unlock(&mk_instance_mutex);

	return !has_active_spawn;
}

/**
 * CPU management functions for instances
 */

/*
 * Wait for the CPUs of a halted instance to park. It acknowledges the
 * shutdown before they have reached the park page: they still have to run
 * the rest of the shutdown path, which lives in its own kernel image.
 *
 * Returns 0 when every CPU is parked, -EBUSY if any did not get there.
 */
static int mk_instance_confirm_parked(struct mk_instance *instance)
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

static bool mk_cpu_suits(mk_phys_cpu_t phys_cpu, mk_phys_cpu_t kind)
{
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
 * mk_instance_take_cpus() - Give an instance free CPUs of the pool
 * @instance: Target instance
 * @cpus: Set of physical CPU IDs to move
 *
 * All of them move or none does.
 *
 * Return: 0 on success, -EBUSY if a CPU is not free in the pool or does
 * not suit the instance, or another negative error code.
 */
int mk_instance_take_cpus(struct mk_instance *instance,
			  const struct mk_cpu_set *cpus)
{
	mk_phys_cpu_t phys_cpu, kind;
	bool suit = true;
	unsigned int i;
	int ret;

	if (mk_cpu_set_empty(cpus))
		return 0;

	/* An instance runs on CPUs of one kind, that of its first */
	scoped_guard(mutex, &mk_resources_lock)
		kind = mk_cpu_set_first(&instance->res.cpus);
	if (kind == MK_PHYS_CPU_INVALID)
		kind = mk_cpu_set_first(cpus);

	mk_cpu_set_for_each(i, phys_cpu, cpus)
		suit &= mk_cpu_suits(phys_cpu, kind);
	if (!suit)
		return -EBUSY;

	ret = mk_cpus_move(mk_pool_resources(), &instance->res, cpus);
	return ret == -ENOENT ? -EBUSY : ret;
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
 * Memory management functions for instances
 */

static int mk_instance_reserve_memory(struct mk_instance *instance,
				      const struct mk_dt_config *config)
{
	return mk_instance_alloc_memory(instance, config->memory_size,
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
	if (!instance)
		return;

	/*
	 * The arch's boot structures are all carved from the control block,
	 * so they are returned to the pool as one allocation rather than
	 * individually. Freeing them piecemeal would punch holes in the
	 * block's bitmap and leave the rest of it allocated.
	 */
	if (!list_empty(&instance->res.memory))
		mk_instance_release_spawn_state(instance);
	if (instance->ctrl_va) {
		mk_chunk_unmap(instance->ctrl_phys, MK_CTRL_BLOCK_SIZE);
		mk_instance_mem_free(instance, instance->ctrl_va, MK_CTRL_BLOCK_SIZE);
		instance->ctrl_va = NULL;
		instance->ctrl_phys = 0;
		instance->ctrl_used = 0;
	}

	mk_instance_free_regions(instance);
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
	struct mk_resources *pool = mk_pool_resources();
	int ret;

	if (!config || !instance)
		return -EINVAL;

	mk_instance_free_memory(instance);

	ret = mk_instance_reserve_memory(instance, config);
	if (ret)
		return ret;

	/* None of these keeps the instance from being created */
	ret = mk_instance_take_cpus(instance, config->cpus);
	if (ret)
		pr_warn("Instance %d (%s): created without its CPUs: %d\n",
			instance->id, instance->name, ret);

	ret = mk_pci_move(pool, &instance->res, &config->pci_devices);
	if (ret)
		pr_warn("Instance %d (%s): created without its PCI devices: %d\n",
			instance->id, instance->name, ret);

	ret = mk_platform_move(pool, &instance->res, &config->platform_devices);
	if (ret)
		pr_warn("Instance %d (%s): created without its platform devices: %d\n",
			instance->id, instance->name, ret);

	return mk_instance_reserve_virtio_devices(instance, config);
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
		if (mk_chunk_map(virt_to_phys(va), MK_CTRL_BLOCK_SIZE)) {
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

	if (!instance)
		return NULL;

	phys_addr = mk_instance_pool_alloc(instance, size, align, min, max);
	if (!phys_addr) {
		pr_debug("Failed to allocate %zu bytes from instance pool (align=0x%zx)\n", size, align);
		return NULL;
	}

	return phys_to_virt(phys_addr);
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
	if (instance && virt_addr)
		mk_instance_pool_free(instance, virt_to_phys(virt_addr), size);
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
 * The kernel of a halted instance is going or gone: nothing more is said
 * to it, and it has no device left to drive. No wakeups are published
 * here: its CPUs may still be on their way to the park loop, and poking
 * its context while its kernel also publishes on it corrupts the
 * single-producer mailbox.
 */
static void mk_instance_cut_off(struct mk_instance *instance)
{
	WRITE_ONCE(instance->silent, true);
	mk_ipi_rx_del(instance);
	/* Not at the next boot: a backend may set its device up again before then */
	mk_virtio_table_reset(instance);
	mk_instance_fence_devices(instance);
	mk_instance_notify_stopped(instance);
}

/*
 * An instance is active for as long as a CPU may run its kernel, whatever
 * that kernel said: its image, memory, CPUs and devices are taken from an
 * active instance only by asking its kernel, and one that was cut off
 * answers nothing. So a halt stops the instance only once every CPU it
 * started is seen parked. Until then it can be force halted, and that is
 * all.
 */
static int mk_instance_settle_halted(struct mk_instance *instance)
{
	guard(mutex)(&instance->image_lock);

	if (READ_ONCE(instance->state) != MK_STATE_ACTIVE)
		return 0;

	mk_instance_cut_off(instance);
	if (mk_instance_confirm_parked(instance)) {
		pr_err("Instance %d (%s) halted with CPUs still running: it stays active until a force halt stops them\n",
		       instance->id, instance->name);
		return -ETIMEDOUT;
	}

	mk_instance_set_state(instance, MK_STATE_LOADED);
	pr_info("Instance %d (%s) halted, CPUs parked in pool\n",
		instance->id, instance->name);
	return 0;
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
 * running in the first place; -ETIMEDOUT if it is still running, which
 * includes one that said it halted and has a CPU that never parked; -EINTR
 * if a signal ended the wait; another negative error code if it could not
 * be asked.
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
	if (ret == 0)
		ret = mk_instance_settle_halted(instance);

	return ret;
}

/**
 * mk_instance_force_halt - Forcible shutdown of a multikernel instance via NMI
 * @instance: Instance to halt
 *
 * Forces a spawn kernel's CPUs to stop by arming the force-halt marker
 * in the instance's shared IPI area and sending NMIs directly to each
 * CPU. The NMI handler tests the marker and parks the CPU in the pool.
 * The instance is cut off either way; a CPU that is not seen parked
 * keeps it active until a repeat reaches it.
 *
 * No message is queued and no doorbell is rung: a ring message is
 * consumed by the instance's ordinary interrupt path, which on a
 * responsive kernel races the NMIs for it and can leave them with
 * nothing to act on. The marker is host-owned and survives until the
 * instance is re-executed, so the NMIs act on it regardless of timing.
 *
 * Use when: The spawn kernel is stuck/crashed and not responding to graceful
 * shutdown, or when graceful shutdown has failed. May be repeated: a CPU
 * that is already parked absorbs the NMI in the park loop, so a rerun only
 * rescues CPUs an earlier halt missed.
 *
 * Returns: 0 once every CPU is parked or if the instance was not running,
 * -ETIMEDOUT if a CPU never parked, another negative error code if the
 * instance cannot be force halted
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

		if (mk_cpu_set_contains(&mk_self->res.cpus, phys))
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

	if (missing)
		return -ETIMEDOUT;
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

	guard(mutex)(&instance->image_lock);

	if (READ_ONCE(instance->state) != MK_STATE_ACTIVE)
		return 0;

	if (mk_cpu_set_empty(&instance->res.cpus)) {
		pr_err("Instance %d: no force-halt targets\n", mk_id);
		return -EINVAL;
	}

	pr_info("Force halting multikernel instance %d via NMI\n", mk_id);

	mk_arm_force_halt(instance);

	ret = mk_fence_cpus(instance, &instance->res.cpus);
	mk_instance_cut_off(instance);
	/* With a CPU left it stays active, to be force halted again */
	if (!ret)
		mk_instance_set_state(instance, MK_STATE_LOADED);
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

	ret = mk_register_msg_handler(MK_MSG_SYSTEM, mk_system_msg_handler, NULL);
	if (ret < 0) {
		pr_err("Failed to register system message handler: %d\n", ret);
		return ret;
	}

	ret = mk_hotplug_init();
	if (ret < 0) {
		pr_err("Failed to initialize multikernel hotplug: %d\n", ret);
		mk_unregister_msg_handler(MK_MSG_SYSTEM, mk_system_msg_handler);
		return ret;
	}

	ret = mk_kernfs_init();
	if (ret < 0) {
		pr_err("Failed to initialize multikernel sysfs interface: %d\n", ret);
		mk_hotplug_cleanup();
		mk_unregister_msg_handler(MK_MSG_SYSTEM, mk_system_msg_handler);
		return ret;
	}

	pr_info("Multikernel support initialized\n");
	return 0;
}

/* Initialize multikernel after core kernel subsystems are ready */
subsys_initcall(multikernel_init);
