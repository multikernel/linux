// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * Host side of the virtio transport: the table shared with each spawn,
 * the status handshake with its drivers, and the backends that serve the
 * devices.
 */
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/irqdomain.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/range.h>
#include <linux/slab.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ring.h>
#include <linux/vringh.h>
#include <linux/multikernel.h>
#include <uapi/linux/multikernel_virtio.h>
#include "internal.h"

static_assert(sizeof(struct mk_virtio_queue) == 64);
static_assert(sizeof(struct mk_virtio_entry) == MK_VIRTIO_ENTRY_SIZE);
static_assert(sizeof(struct mk_virtio_table) == 4096);
static_assert(offsetof(struct mk_virtio_entry, config) == 128);
static_assert(offsetof(struct mk_virtio_entry, queues) == 384);
static_assert(MK_VIRTIO_LINES == MK_DOORBELL_BLOCK);
static_assert(MK_VIRTIO_MAX_QUEUES <= MK_VIRTIO_LINE_CTRL);

struct mk_virtio_kick {
	struct mk_virtio_hdev *hdev;
	unsigned int queue;
	unsigned int irq;
};

struct mk_virtio_host {
	struct mk_instance *instance;
	struct mk_virtio_table *table;
	struct mutex lock;		/* start, stop and the status handshake */
	struct list_head list;
	struct mk_virtio_hdev devs[MK_VIRTIO_MAX_DEVICES];
	unsigned int ctrl_irqs[MK_VIRTIO_MAX_DEVICES];
	struct mk_virtio_kick kicks[MK_VIRTIO_MAX_DEVICES][MK_VIRTIO_MAX_QUEUES];
};

static struct mk_virtio_host *mk_virtio_hdev_host(struct mk_virtio_hdev *hdev)
{
	return container_of(hdev - hdev->index, struct mk_virtio_host, devs[0]);
}

/*
 * Serializes the backend list, the host list, bind and unbind. Taken
 * before a host's own lock, so that one instance's devices stopping
 * never hold up another instance's handshake.
 */
static DEFINE_MUTEX(mk_virtio_mutex);
static LIST_HEAD(mk_virtio_backends);
static LIST_HEAD(mk_virtio_hosts);

/*
 * A backend that has to wait for someone before it can stop starts the
 * wait here, for all devices of an instance at once.
 */
static void mk_virtio_hdev_stop_prepare(struct mk_virtio_hdev *hdev)
{
	if (hdev->started && hdev->backend->stop_prepare)
		hdev->backend->stop_prepare(hdev);
}

static irqreturn_t mk_virtio_kick_irq(int irq, void *data)
{
	struct mk_virtio_kick *kick = data;

	/* Backends keep what a kick looks at under RCU */
	rcu_read_lock();
	kick->hdev->backend->kick(kick->hdev, kick->queue);
	rcu_read_unlock();
	return IRQ_HANDLED;
}

static void mk_virtio_hdev_kicks_off(struct mk_virtio_hdev *hdev)
{
	struct mk_virtio_kick *kicks = mk_virtio_hdev_host(hdev)->kicks[hdev->index];
	unsigned int q;

	for (q = 0; q < hdev->num_queues; q++) {
		if (!kicks[q].irq)
			continue;
		free_irq(kicks[q].irq, &kicks[q]);
		irq_dispose_mapping(kicks[q].irq);
		kicks[q].irq = 0;
	}
}

/* A kick from before this is still pending on its line and is taken now */
static int mk_virtio_hdev_kicks_on(struct mk_virtio_hdev *hdev)
{
	struct mk_virtio_kick *kicks = mk_virtio_hdev_host(hdev)->kicks[hdev->index];
	unsigned int q, irq;
	int ret;

	for (q = 0; q < hdev->num_queues; q++) {
		irq = mk_doorbell_irq(hdev->instance, hdev->line + q, NULL);
		if (!irq) {
			ret = -ENOMEM;
			goto off;
		}
		kicks[q].hdev = hdev;
		kicks[q].queue = q;
		ret = request_irq(irq, mk_virtio_kick_irq, 0, "mk-virtio-kick", &kicks[q]);
		if (ret) {
			irq_dispose_mapping(irq);
			goto off;
		}
		kicks[q].irq = irq;
	}
	return 0;
off:
	mk_virtio_hdev_kicks_off(hdev);
	return ret;
}

static void mk_virtio_hdev_start(struct mk_virtio_hdev *hdev)
{
	if (hdev->backend->start(hdev))
		return;
	if (mk_virtio_hdev_kicks_on(hdev)) {
		if (hdev->backend->stop_prepare)
			hdev->backend->stop_prepare(hdev);
		hdev->backend->stop(hdev);
		return;
	}
	hdev->started = true;
}

static void mk_virtio_hdev_stop(struct mk_virtio_hdev *hdev)
{
	if (!hdev->started)
		return;
	hdev->started = false;
	/* No kick runs once its interrupt is freed */
	mk_virtio_hdev_kicks_off(hdev);
	hdev->backend->stop(hdev);
}

static void mk_virtio_hdev_bind(struct mk_virtio_hdev *hdev,
				const struct mk_virtio_backend *backend)
{
	hdev->entry->device_features = backend->features;
	if (backend->bind(hdev)) {
		hdev->entry->device_features = 0;
		return;
	}
	hdev->backend = backend;
}

static void mk_virtio_hdev_unbind(struct mk_virtio_hdev *hdev)
{
	const struct mk_virtio_backend *backend = hdev->backend;

	if (!backend)
		return;
	mk_virtio_hdev_stop_prepare(hdev);
	mk_virtio_hdev_stop(hdev);
	hdev->backend = NULL;
	backend->unbind(hdev);
	hdev->entry->device_features = 0;
}

static void mk_virtio_hdev_ctrl(struct mk_virtio_hdev *hdev)
{
	struct mk_virtio_entry *e = hdev->entry;
	u32 seq = READ_ONCE(e->req_seq);
	u32 status;

	status = READ_ONCE(e->status);

	if (xchg(&e->config_written, 0) && hdev->backend &&
	    hdev->backend->config_written)
		hdev->backend->config_written(hdev);

	if (!status) {
		mk_virtio_hdev_stop_prepare(hdev);
		mk_virtio_hdev_stop(hdev);
	} else if (hdev->backend) {
		if ((status & VIRTIO_CONFIG_S_FEATURES_OK) &&
		    (READ_ONCE(e->driver_features) & ~e->device_features))
			WRITE_ONCE(e->status, status & ~VIRTIO_CONFIG_S_FEATURES_OK);
		if ((status & VIRTIO_CONFIG_S_DRIVER_OK) && !hdev->started)
			mk_virtio_hdev_start(hdev);
	}

	/* The driver reads status after it sees the ack */
	smp_wmb();
	WRITE_ONCE(e->ack_seq, seq);
}

static irqreturn_t mk_virtio_ctrl_irq(int irq, void *data)
{
	struct mk_virtio_hdev *hdev = data;

	guard(mutex)(&mk_virtio_hdev_host(hdev)->lock);
	mk_virtio_hdev_ctrl(hdev);
	return IRQ_HANDLED;
}

void mk_virtio_hdev_call(struct mk_virtio_hdev *hdev, unsigned int queue)
{
	if (queue < MK_VIRTIO_LINE_CTRL)
		mk_doorbell_ring(hdev->instance, hdev->line + queue);
}
EXPORT_SYMBOL_GPL(mk_virtio_hdev_call);

void mk_virtio_hdev_config_call(struct mk_virtio_hdev *hdev)
{
	mk_doorbell_ring(hdev->instance, hdev->line + MK_VIRTIO_LINE_CTRL);
}
EXPORT_SYMBOL_GPL(mk_virtio_hdev_config_call);

struct mk_virtio_map {
	unsigned int nr;
	struct vringh_range ranges[] __counted_by(nr);
};

/**
 * mk_virtio_hdev_memory - The memory of a device's instance
 * @hdev: The device
 * @ranges: Filled with the instance's memory ranges
 * @max: The size of @ranges
 *
 * For a backend whose device reaches the memory on its own.
 *
 * Return: the number of ranges filled in, at most @max
 */
unsigned int mk_virtio_hdev_memory(struct mk_virtio_hdev *hdev,
				   struct range *ranges, unsigned int max)
{
	struct mk_range *region;
	unsigned int nr = 0;

	guard(mutex)(&mk_resources_lock);
	list_for_each_entry(region, &hdev->instance->res.memory, list) {
		if (nr == max) {
			pr_warn_once("mk-virtio: more than %u memory ranges, the rest stay unreachable\n",
				     max);
			break;
		}
		ranges[nr].start = region->res.start;
		ranges[nr].end = region->res.end;
		nr++;
	}
	return nr;
}
EXPORT_SYMBOL_GPL(mk_virtio_hdev_memory);

/**
 * mk_virtio_hdev_map - Map the memory of a device's instance
 * @hdev: The device
 *
 * Instance memory is hot-removed from this kernel and so is not in its
 * direct map. Every address the driver hands over is looked up in the
 * returned map before it is used: the driver is another kernel, and a
 * bad address must break the ring, never this kernel.
 *
 * Return: the map, or an ERR_PTR()
 */
struct mk_virtio_map *mk_virtio_hdev_map(struct mk_virtio_hdev *hdev)
{
	struct mk_virtio_map *map;
	struct mk_range *region;
	unsigned int nr = 0, i;

	scoped_guard(mutex, &mk_resources_lock) {
		list_for_each_entry(region, &hdev->instance->res.memory, list)
			nr++;
		map = kzalloc_flex(*map, ranges, nr);
		if (!map)
			return ERR_PTR(-ENOMEM);
		map->nr = nr;
		i = 0;
		list_for_each_entry(region, &hdev->instance->res.memory, list) {
			map->ranges[i].start = region->res.start;
			map->ranges[i].end_incl = region->res.end;
			i++;
		}
	}

	for (i = 0; i < map->nr; i++) {
		struct vringh_range *r = &map->ranges[i];
		void *va = memremap(r->start, r->end_incl - r->start + 1,
				    MEMREMAP_WB);

		if (!va) {
			map->nr = i;
			mk_virtio_unmap(map);
			return ERR_PTR(-ENOMEM);
		}
		r->offset = (u64)(unsigned long)va - r->start;
	}
	return map;
}
EXPORT_SYMBOL_GPL(mk_virtio_hdev_map);

void mk_virtio_unmap(struct mk_virtio_map *map)
{
	unsigned int i;

	for (i = 0; i < map->nr; i++)
		memunmap((void *)(unsigned long)(map->ranges[i].start +
						 map->ranges[i].offset));
	kfree(map);
}
EXPORT_SYMBOL_GPL(mk_virtio_unmap);

/**
 * mk_virtio_map_range - Find the range of the instance's memory at an address
 * @map: The instance's memory
 * @addr: A physical address the driver handed over
 * @range: Filled with the range, and the offset that turns an address in
 *	   it into a kernel address
 *
 * The getrange of a vringh, see vringh_getdesc_kern_range().
 *
 * Return: whether @addr is in the instance's memory
 */
bool mk_virtio_map_range(const struct mk_virtio_map *map, u64 addr,
			 struct vringh_range *range)
{
	unsigned int i;

	for (i = 0; i < map->nr; i++) {
		if (addr >= map->ranges[i].start &&
		    addr <= map->ranges[i].end_incl) {
			*range = map->ranges[i];
			return true;
		}
	}
	return false;
}
EXPORT_SYMBOL_GPL(mk_virtio_map_range);

static void *mk_virtio_map_va(const struct mk_virtio_map *map, u64 addr,
			      u64 len)
{
	struct vringh_range r;

	if (addr + len - 1 < addr || !mk_virtio_map_range(map, addr, &r) ||
	    addr + len - 1 > r.end_incl)
		return NULL;
	return (void *)(unsigned long)(addr + r.offset);
}

/**
 * mk_virtio_hdev_vring - Find a queue's split ring in the instance's memory
 * @hdev: The device
 * @map: The instance's memory
 * @queue: The queue
 * @vr: Filled with the ring's size and kernel addresses
 *
 * Return: 0, -ENXIO if the driver has not set the queue up, or -EINVAL
 * if the ring is not in the instance's memory
 */
int mk_virtio_hdev_vring(struct mk_virtio_hdev *hdev,
			 const struct mk_virtio_map *map, unsigned int queue,
			 struct vring *vr)
{
	struct mk_virtio_queue *q = &hdev->entry->queues[queue];
	u32 num = READ_ONCE(q->num);

	if (!READ_ONCE(q->enable) || !num || num > 32768 || !is_power_of_2(num))
		return -ENXIO;

	vr->num = num;
	vr->desc = mk_virtio_map_va(map, READ_ONCE(q->desc),
				    num * sizeof(struct vring_desc));
	vr->avail = mk_virtio_map_va(map, READ_ONCE(q->avail),
				     sizeof(struct vring_avail) +
				     (num + 1) * sizeof(__virtio16));
	vr->used = mk_virtio_map_va(map, READ_ONCE(q->used),
				    sizeof(struct vring_used) +
				    num * sizeof(struct vring_used_elem) +
				    sizeof(__virtio16));
	return vr->desc && vr->avail && vr->used ? 0 : -EINVAL;
}
EXPORT_SYMBOL_GPL(mk_virtio_hdev_vring);

static const struct mk_virtio_backend *mk_virtio_find_backend(u32 device_id)
{
	const struct mk_virtio_backend *backend;

	list_for_each_entry(backend, &mk_virtio_backends, list)
		if (backend->device_id == device_id)
			return backend;
	return NULL;
}

int mk_virtio_register_backend(struct mk_virtio_backend *backend)
{
	struct mk_virtio_host *host;
	unsigned int i;

	mutex_lock(&mk_virtio_mutex);
	if (mk_virtio_find_backend(backend->device_id)) {
		mutex_unlock(&mk_virtio_mutex);
		return -EEXIST;
	}
	list_add_tail(&backend->list, &mk_virtio_backends);
	list_for_each_entry(host, &mk_virtio_hosts, list) {
		for (i = 0; i < host->table->num_devices; i++) {
			struct mk_virtio_hdev *hdev = &host->devs[i];

			if (hdev->backend || hdev->entry->device_id != backend->device_id)
				continue;
			mutex_lock(&host->lock);
			mk_virtio_hdev_bind(hdev, backend);
			mutex_unlock(&host->lock);
		}
	}
	mutex_unlock(&mk_virtio_mutex);
	return 0;
}
EXPORT_SYMBOL_GPL(mk_virtio_register_backend);

void mk_virtio_unregister_backend(struct mk_virtio_backend *backend)
{
	struct mk_virtio_host *host;
	unsigned int i;

	mutex_lock(&mk_virtio_mutex);
	list_for_each_entry(host, &mk_virtio_hosts, list) {
		mutex_lock(&host->lock);
		for (i = 0; i < host->table->num_devices; i++)
			if (host->devs[i].backend == backend)
				mk_virtio_hdev_unbind(&host->devs[i]);
		mutex_unlock(&host->lock);
	}
	list_del(&backend->list);
	mutex_unlock(&mk_virtio_mutex);
}
EXPORT_SYMBOL_GPL(mk_virtio_unregister_backend);

/**
 * mk_virtio_claim() - Bind a backend to one named device of an instance
 * @instance: The instance the device belongs to
 * @name: The device's name in the instance's overlay
 * @backend: A backend outside the device id registry
 * @priv: What the backend's callbacks find in the device's priv
 *
 * The backend registered for the device's id gives way to the claim until
 * the driver has touched the device: claiming is how a device is chosen
 * to be served by something else.
 *
 * Returns: 0, -ENODEV if the instance has no such device, -EBUSY if
 * another claim holds it or its driver is already at work, or -EIO if the
 * backend's bind failed.
 */
int mk_virtio_claim(struct mk_instance *instance, const char *name,
		    const struct mk_virtio_backend *backend, void *priv)
{
	struct mk_virtio_host *host;
	unsigned int i;

	guard(mutex)(&mk_virtio_mutex);
	host = instance->virtio_host;
	if (!host)
		return -ENODEV;
	for (i = 0; i < host->table->num_devices; i++) {
		struct mk_virtio_hdev *hdev = &host->devs[i];

		if (strcmp(hdev->name, name))
			continue;
		guard(mutex)(&host->lock);
		if (hdev->backend) {
			if (hdev->backend != mk_virtio_find_backend(hdev->entry->device_id) ||
			    hdev->started || READ_ONCE(hdev->entry->status))
				return -EBUSY;
			mk_virtio_hdev_unbind(hdev);
		}
		hdev->priv = priv;
		mk_virtio_hdev_bind(hdev, backend);
		return hdev->backend ? 0 : -EIO;
	}
	return -ENODEV;
}

/**
 * mk_virtio_claim_by_name() - Bind a backend to a device of a named instance
 * @instance: The instance's name
 * @device: The device's name in the instance's overlay
 * @backend: A backend outside the device id registry
 * @priv: What the backend's callbacks find in the device's priv
 *
 * Returns: as mk_virtio_claim(), and -ENODEV if there is no such instance.
 */
int mk_virtio_claim_by_name(const char *instance, const char *device,
			    const struct mk_virtio_backend *backend, void *priv)
{
	struct mk_instance *found;
	int ret;

	scoped_guard(mutex, &mk_instance_mutex) {
		found = mk_instance_find_by_name(instance);
		if (!found)
			return -ENODEV;
		mk_instance_get(found);
	}
	ret = mk_virtio_claim(found, device, backend, priv);
	mk_instance_put(found);
	return ret;
}
EXPORT_SYMBOL_GPL(mk_virtio_claim_by_name);

/**
 * mk_virtio_unclaim() - Undo mk_virtio_claim()
 * @backend: The backend that claimed
 * @priv: The priv it claimed with
 *
 * The device is looked up again because its instance may be gone, in
 * which case the backend's unbind has already run.
 */
void mk_virtio_unclaim(const struct mk_virtio_backend *backend, void *priv)
{
	struct mk_virtio_host *host;
	unsigned int i;

	guard(mutex)(&mk_virtio_mutex);
	list_for_each_entry(host, &mk_virtio_hosts, list) {
		for (i = 0; i < host->table->num_devices; i++) {
			struct mk_virtio_hdev *hdev = &host->devs[i];

			if (hdev->backend != backend || hdev->priv != priv)
				continue;
			guard(mutex)(&host->lock);
			mk_virtio_hdev_unbind(hdev);
			return;
		}
	}
}
EXPORT_SYMBOL_GPL(mk_virtio_unclaim);

static int mk_virtio_host_create(struct mk_instance *instance)
{
	struct mk_virtio_table *table = instance->virtio_table;
	struct mk_virtio_host *host;
	struct mk_virtio_dev *vdev;
	unsigned int i;

	host = kzalloc_obj(*host, GFP_KERNEL);
	if (!host)
		return -ENOMEM;
	mutex_init(&host->lock);

	host->instance = instance;
	host->table = table;
	for (i = 0; i < table->num_devices; i++) {
		struct mk_virtio_hdev *hdev = &host->devs[i];

		hdev->instance = instance;
		hdev->entry = (void *)table + MK_VIRTIO_ENTRY_OFFSET(i);
		hdev->index = i;
	}
	i = 0;
	list_for_each_entry(vdev, &instance->virtio_devices, list) {
		host->devs[i].line = vdev->db_block * MK_DOORBELL_BLOCK;
		host->devs[i].num_queues = min_t(u32, vdev->num_queues,
						 MK_VIRTIO_MAX_QUEUES);
		strscpy(host->devs[i++].name, vdev->name);
	}

	mutex_lock(&mk_virtio_mutex);
	instance->virtio_host = host;
	list_add_tail(&host->list, &mk_virtio_hosts);
	mutex_lock(&host->lock);
	for (i = 0; i < table->num_devices; i++) {
		const struct mk_virtio_backend *backend =
			mk_virtio_find_backend(host->devs[i].entry->device_id);

		if (backend)
			mk_virtio_hdev_bind(&host->devs[i], backend);
	}
	mutex_unlock(&host->lock);
	mutex_unlock(&mk_virtio_mutex);

	for (i = 0; i < table->num_devices; i++) {
		unsigned int irq = mk_doorbell_irq(instance, host->devs[i].line +
						   MK_VIRTIO_LINE_CTRL, NULL);

		if (!irq)
			return -ENOMEM;
		if (request_threaded_irq(irq, NULL, mk_virtio_ctrl_irq, IRQF_ONESHOT,
					 "mk-virtio-ctrl", &host->devs[i])) {
			irq_dispose_mapping(irq);
			return -ENOMEM;
		}
		host->ctrl_irqs[i] = irq;
	}
	return 0;
}

static void mk_virtio_host_stop_all(struct mk_instance *instance)
{
	struct mk_virtio_host *host = instance->virtio_host;
	unsigned int i;

	if (!host)
		return;
	mutex_lock(&host->lock);
	for (i = 0; i < host->table->num_devices; i++)
		mk_virtio_hdev_stop_prepare(&host->devs[i]);
	for (i = 0; i < host->table->num_devices; i++)
		mk_virtio_hdev_stop(&host->devs[i]);
	mutex_unlock(&host->lock);
}

/**
 * mk_virtio_memory_added() - An instance gained a memory region
 * @instance: The instance
 * @start: Physical start of the region
 * @size: Its size
 */
void mk_virtio_memory_added(struct mk_instance *instance, phys_addr_t start,
			    size_t size)
{
	struct mk_virtio_host *host = instance->virtio_host;
	unsigned int i;

	if (!host)
		return;
	guard(mutex)(&host->lock);
	for (i = 0; i < host->table->num_devices; i++) {
		struct mk_virtio_hdev *hdev = &host->devs[i];

		if (hdev->started && hdev->backend->memory_added)
			hdev->backend->memory_added(hdev, start, size);
	}
}

/**
 * mk_virtio_memory_removing() - An instance is about to lose a region
 * @instance: The instance, which has already given the memory up
 * @start: Physical start of the region
 * @size: Its size
 *
 * When this returns no device of the instance reaches the region.
 */
void mk_virtio_memory_removing(struct mk_instance *instance, phys_addr_t start,
			       size_t size)
{
	struct mk_virtio_host *host = instance->virtio_host;
	unsigned int i;

	if (!host)
		return;
	guard(mutex)(&host->lock);
	for (i = 0; i < host->table->num_devices; i++) {
		struct mk_virtio_hdev *hdev = &host->devs[i];

		if (hdev->started && hdev->backend->memory_removing)
			hdev->backend->memory_removing(hdev, start, size);
	}
}

static void mk_virtio_host_destroy(struct mk_instance *instance)
{
	struct mk_virtio_host *host = instance->virtio_host;
	unsigned int i;

	if (!host)
		return;
	/* Before the lock its handler takes */
	for (i = 0; i < host->table->num_devices; i++) {
		if (!host->ctrl_irqs[i])
			continue;
		free_irq(host->ctrl_irqs[i], &host->devs[i]);
		irq_dispose_mapping(host->ctrl_irqs[i]);
	}

	mutex_lock(&mk_virtio_mutex);
	mutex_lock(&host->lock);
	for (i = 0; i < host->table->num_devices; i++)
		mk_virtio_hdev_stop_prepare(&host->devs[i]);
	for (i = 0; i < host->table->num_devices; i++)
		mk_virtio_hdev_unbind(&host->devs[i]);
	mutex_unlock(&host->lock);
	list_del(&host->list);
	instance->virtio_host = NULL;
	mutex_unlock(&mk_virtio_mutex);

	kfree(host);
}

int mk_virtio_table_alloc(struct mk_instance *instance)
{
	struct mk_virtio_table *table;
	struct mk_virtio_dev *vdev;
	phys_addr_t phys;
	int i = 0;

	if (instance->virtio_table)
		return 0;

	list_for_each_entry(vdev, &instance->virtio_devices, list) {
		int block = mk_doorbell_block_alloc(instance);

		if (block < 0)
			return block;
		vdev->db_block = block;
	}

	phys = mk_pool_mem_zalloc(MK_VIRTIO_TABLE_SIZE);
	if (!phys)
		return -ENOMEM;

	table = phys_to_virt(phys);
	table->magic = MK_VIRTIO_TABLE_MAGIC;
	table->version = MK_VIRTIO_TABLE_VERSION;
	table->entry_size = MK_VIRTIO_ENTRY_SIZE;
	table->config_offset = offsetof(struct mk_virtio_entry, config);
	table->config_size = MK_VIRTIO_CONFIG_SIZE;
	table->queues_offset = offsetof(struct mk_virtio_entry, queues);
	table->queue_size = sizeof(struct mk_virtio_queue);
	table->num_devices = instance->virtio_device_count;
	table->device_instance = mk_self->id;

	list_for_each_entry(vdev, &instance->virtio_devices, list) {
		struct mk_virtio_entry *e = (void *)table + MK_VIRTIO_ENTRY_OFFSET(i);
		int q;

		e->device_id = vdev->device_id;
		e->vendor_id = MK_VIRTIO_TABLE_MAGIC;
		e->num_queues = vdev->num_queues;
		e->db_block = vdev->db_block;
		for (q = 0; q < vdev->num_queues; q++)
			e->queues[q].num_max = vdev->queue_size;
		i++;
	}

	instance->virtio_table = table;
	return mk_virtio_host_create(instance);
}

void mk_virtio_devices_free(struct mk_instance *instance)
{
	struct mk_virtio_dev *vdev, *tmp;

	mk_virtio_host_destroy(instance);
	list_for_each_entry_safe(vdev, tmp, &instance->virtio_devices, list) {
		list_del(&vdev->list);
		kfree(vdev);
	}
	instance->virtio_device_count = 0;

	if (instance->virtio_table) {
		mk_pool_mem_zfree(virt_to_phys(instance->virtio_table),
				  MK_VIRTIO_TABLE_SIZE);
		instance->virtio_table = NULL;
	}
}

void mk_virtio_table_reset(struct mk_instance *instance)
{
	struct mk_virtio_table *table = instance->virtio_table;
	int i, q;

	if (!table)
		return;

	/* The spawn that negotiated these is gone */
	mk_virtio_host_stop_all(instance);

	for (i = 0; i < table->num_devices; i++) {
		struct mk_virtio_entry *e = (void *)table + MK_VIRTIO_ENTRY_OFFSET(i);

		e->driver_features = 0;
		e->status = 0;
		e->req_seq = 0;
		e->ack_seq = 0;
		e->config_written = 0;
		for (q = 0; q < MK_VIRTIO_MAX_QUEUES; q++) {
			e->queues[q].desc = 0;
			e->queues[q].avail = 0;
			e->queues[q].used = 0;
			e->queues[q].num = 0;
			e->queues[q].enable = 0;
		}
	}
}
