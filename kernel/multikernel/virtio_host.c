// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * Host side of the virtio transport: the table shared with each spawn,
 * the status handshake with its drivers, and the backends that serve the
 * devices.
 */
#include <linux/cleanup.h>
#include <linux/container_of.h>
#include <linux/err.h>
#include <linux/export.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/irqdomain.h>
#include <linux/list.h>
#include <linux/log2.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/of_platform.h>
#include <linux/platform_device.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ring.h>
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
	struct mk_virtio_table *table;	/* pool memory, shared with the spawn */
	struct mutex lock;		/* start, stop and the status handshake */
	struct list_head list;
	/* The table is the spawn's to write, so what it says is not used */
	unsigned int num_devs;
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

static struct mk_virtio_entry *mk_virtio_table_entry(struct mk_virtio_table *table,
						     unsigned int i)
{
	return (void *)table + MK_VIRTIO_ENTRY_OFFSET(i);
}

static irqreturn_t mk_virtio_kick_irq(int irq, void *data)
{
	struct mk_virtio_kick *kick = data;

	/* Backends keep what a kick looks at under RCU */
	guard(rcu)();
	kick->hdev->backend->kick(kick->hdev, kick->queue);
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
	mk_virtio_hdev_stop(hdev);
	hdev->backend = NULL;
	backend->unbind(hdev);
	hdev->entry->device_features = 0;
}

static void mk_virtio_hdev_ctrl(struct mk_virtio_hdev *hdev)
{
	struct mk_virtio_entry *e = hdev->entry;
	u32 seq = READ_ONCE(e->req_seq);
	u32 status = READ_ONCE(e->status);

	if (xchg(&e->config_written, 0) && hdev->backend &&
	    hdev->backend->config_written)
		hdev->backend->config_written(hdev);

	if (!status) {
		mk_virtio_hdev_stop(hdev);
	} else if (hdev->backend) {
		if ((status & VIRTIO_CONFIG_S_FEATURES_OK) &&
		    (READ_ONCE(e->driver_features) & ~e->device_features))
			WRITE_ONCE(e->status, status & ~VIRTIO_CONFIG_S_FEATURES_OK);
		if ((status & VIRTIO_CONFIG_S_DRIVER_OK) && !hdev->started)
			mk_virtio_hdev_start(hdev);
	}

	/* Pairs with smp_rmb() in mk_virtio_sync(), which then reads status */
	smp_store_release(&e->ack_seq, seq);
}

static irqreturn_t mk_virtio_ctrl_irq(int irq, void *data)
{
	struct mk_virtio_hdev *hdev = data;

	guard(mutex)(&mk_virtio_hdev_host(hdev)->lock);
	mk_virtio_hdev_ctrl(hdev);
	return IRQ_HANDLED;
}

/**
 * mk_virtio_hdev_call() - Interrupt the driver for a queue
 * @hdev: The device
 * @queue: The queue with new used buffers
 */
void mk_virtio_hdev_call(struct mk_virtio_hdev *hdev, unsigned int queue)
{
	if (queue < MK_VIRTIO_LINE_CTRL)
		mk_doorbell_ring(hdev->instance, hdev->line + queue);
}
EXPORT_SYMBOL_GPL(mk_virtio_hdev_call);

/**
 * mk_virtio_hdev_config_call() - Tell the driver that config space changed
 * @hdev: The device
 */
void mk_virtio_hdev_config_call(struct mk_virtio_hdev *hdev)
{
	mk_doorbell_ring(hdev->instance, hdev->line + MK_VIRTIO_LINE_CTRL);
}
EXPORT_SYMBOL_GPL(mk_virtio_hdev_config_call);

static void *mk_virtio_vring_pin(struct mk_virtio_hdev *hdev,
				 struct mk_virtio_vring *ring, unsigned int i,
				 u64 addr, size_t len)
{
	struct mk_grant_pin *pin;

	pin = mk_grant_pin(hdev->instance, addr, len);
	if (IS_ERR(pin))
		return ERR_CAST(pin);
	ring->pins[i] = pin;

	guard(rcu)();
	return mk_grant_va(hdev->instance, addr, len);
}

/**
 * mk_virtio_vring_get() - Find a queue's split ring in the instance's memory
 * @hdev: The device
 * @queue: The queue
 * @ring: Filled with the ring's size and addresses here
 *
 * The ring stays where it is until mk_virtio_vring_put(): its memory
 * cannot be taken from the instance meanwhile. May sleep.
 *
 * Return: 0, -ENXIO if the driver has not set the queue up, -EFAULT if
 * the ring is not in the instance's memory, or -EBUSY if that memory is
 * being taken back.
 */
int mk_virtio_vring_get(struct mk_virtio_hdev *hdev, unsigned int queue,
			struct mk_virtio_vring *ring)
{
	struct mk_virtio_queue *q = &hdev->entry->queues[queue];
	u32 num = READ_ONCE(q->num);
	void *desc, *avail, *used;

	memset(ring, 0, sizeof(*ring));
	if (!READ_ONCE(q->enable) || !num || num > 32768 || !is_power_of_2(num))
		return -ENXIO;

	/* Both rings end with an event index */
	desc = mk_virtio_vring_pin(hdev, ring, 0, READ_ONCE(q->desc),
				   num * sizeof(struct vring_desc));
	if (IS_ERR(desc))
		return PTR_ERR(desc);

	avail = mk_virtio_vring_pin(hdev, ring, 1, READ_ONCE(q->avail),
				    sizeof(struct vring_avail) +
				    (num + 1) * sizeof(__virtio16));
	if (IS_ERR(avail)) {
		mk_virtio_vring_put(ring);
		return PTR_ERR(avail);
	}

	used = mk_virtio_vring_pin(hdev, ring, 2, READ_ONCE(q->used),
				   sizeof(struct vring_used) +
				   num * sizeof(struct vring_used_elem) +
				   sizeof(__virtio16));
	if (IS_ERR(used)) {
		mk_virtio_vring_put(ring);
		return PTR_ERR(used);
	}

	ring->vr.num = num;
	ring->vr.desc = desc;
	ring->vr.avail = avail;
	ring->vr.used = used;
	return 0;
}
EXPORT_SYMBOL_GPL(mk_virtio_vring_get);

/**
 * mk_virtio_vring_put() - Let go of a ring from mk_virtio_vring_get()
 * @ring: The ring, which may be empty
 */
void mk_virtio_vring_put(struct mk_virtio_vring *ring)
{
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(ring->pins); i++)
		mk_grant_unpin(ring->pins[i]);
	memset(ring, 0, sizeof(*ring));
}
EXPORT_SYMBOL_GPL(mk_virtio_vring_put);

static const struct mk_virtio_backend *mk_virtio_find_backend(u32 device_id)
{
	const struct mk_virtio_backend *backend;

	list_for_each_entry(backend, &mk_virtio_backends, list)
		if (backend->device_id == device_id)
			return backend;
	return NULL;
}

/**
 * mk_virtio_register_backend() - Serve every device of one virtio device id
 * @backend: The backend, whose device_id is the id
 *
 * Binds the devices with that id that nothing serves yet, and those of
 * instances to come.
 *
 * Return: 0, or -EEXIST if the id has a backend.
 */
int mk_virtio_register_backend(struct mk_virtio_backend *backend)
{
	struct mk_virtio_host *host;
	unsigned int i;

	guard(mutex)(&mk_virtio_mutex);
	if (mk_virtio_find_backend(backend->device_id))
		return -EEXIST;

	list_add_tail(&backend->list, &mk_virtio_backends);
	list_for_each_entry(host, &mk_virtio_hosts, list) {
		guard(mutex)(&host->lock);
		for (i = 0; i < host->num_devs; i++) {
			struct mk_virtio_hdev *hdev = &host->devs[i];

			if (!hdev->backend && hdev->device_id == backend->device_id)
				mk_virtio_hdev_bind(hdev, backend);
		}
	}
	return 0;
}
EXPORT_SYMBOL_GPL(mk_virtio_register_backend);

/**
 * mk_virtio_unregister_backend() - Undo mk_virtio_register_backend()
 * @backend: The backend, unbound from all its devices on return
 */
void mk_virtio_unregister_backend(struct mk_virtio_backend *backend)
{
	struct mk_virtio_host *host;
	unsigned int i;

	guard(mutex)(&mk_virtio_mutex);
	list_for_each_entry(host, &mk_virtio_hosts, list) {
		guard(mutex)(&host->lock);
		for (i = 0; i < host->num_devs; i++)
			if (host->devs[i].backend == backend)
				mk_virtio_hdev_unbind(&host->devs[i]);
	}
	list_del(&backend->list);
}
EXPORT_SYMBOL_GPL(mk_virtio_unregister_backend);

static int mk_virtio_claim(struct mk_instance *instance, const char *name,
			   const struct mk_virtio_backend *backend, void *priv)
{
	struct mk_virtio_host *host;
	unsigned int i;

	guard(mutex)(&mk_virtio_mutex);
	host = instance->virtio_host;
	if (!host)
		return -ENODEV;

	for (i = 0; i < host->num_devs; i++) {
		struct mk_virtio_hdev *hdev = &host->devs[i];

		if (strcmp(hdev->name, name))
			continue;
		guard(mutex)(&host->lock);
		if (hdev->backend) {
			if (hdev->backend != mk_virtio_find_backend(hdev->device_id) ||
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
 * The backend registered for the device's id gives way to the claim until
 * the driver has touched the device: claiming is how a device is chosen
 * to be served by something else.
 *
 * Return: 0, -ENODEV if there is no such instance or device, -EBUSY if
 * another claim holds it or its driver is already at work, or -EIO if the
 * backend's bind failed.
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
 * mk_virtio_unclaim() - Undo mk_virtio_claim_by_name()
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
		for (i = 0; i < host->num_devs; i++) {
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

static int mk_virtio_ctrl_irq_on(struct mk_virtio_host *host, unsigned int i)
{
	struct mk_virtio_hdev *hdev = &host->devs[i];
	unsigned int irq;
	int ret;

	irq = mk_doorbell_irq(host->instance, hdev->line + MK_VIRTIO_LINE_CTRL, NULL);
	if (!irq)
		return -ENOMEM;

	ret = request_threaded_irq(irq, NULL, mk_virtio_ctrl_irq, IRQF_ONESHOT,
				   "mk-virtio-ctrl", hdev);
	if (ret) {
		irq_dispose_mapping(irq);
		return ret;
	}
	host->ctrl_irqs[i] = irq;
	return 0;
}

static struct mk_virtio_table *mk_virtio_table_alloc(void)
{
	struct mk_virtio_table *table;
	phys_addr_t phys;

	phys = mk_pool_mem_zalloc(MK_VIRTIO_TABLE_SIZE);
	if (!phys)
		return NULL;

	table = phys_to_virt(phys);
	table->magic = MK_VIRTIO_TABLE_MAGIC;
	table->version = MK_VIRTIO_TABLE_VERSION;
	table->entry_size = MK_VIRTIO_ENTRY_SIZE;
	table->config_offset = offsetof(struct mk_virtio_entry, config);
	table->config_size = MK_VIRTIO_CONFIG_SIZE;
	table->queues_offset = offsetof(struct mk_virtio_entry, queues);
	table->queue_size = sizeof(struct mk_virtio_queue);
	table->device_instance = mk_self->id;
	return table;
}

static void mk_virtio_table_free(struct mk_virtio_table *table)
{
	mk_pool_mem_zfree(virt_to_phys(table), MK_VIRTIO_TABLE_SIZE);
}

static int mk_virtio_host_add_dev(struct mk_virtio_host *host,
				  const struct mk_virtio_dev *vdev)
{
	struct mk_virtio_hdev *hdev = &host->devs[host->num_devs];
	struct mk_virtio_entry *e = mk_virtio_table_entry(host->table, host->num_devs);
	unsigned int q;
	int block;

	block = mk_doorbell_block_alloc(host->instance);
	if (block < 0)
		return block;

	e->device_id = vdev->device_id;
	e->vendor_id = MK_VIRTIO_TABLE_MAGIC;
	e->num_queues = vdev->num_queues;
	e->db_block = block;
	for (q = 0; q < vdev->num_queues; q++)
		e->queues[q].num_max = vdev->queue_size;

	hdev->instance = host->instance;
	hdev->entry = e;
	hdev->device_id = vdev->device_id;
	hdev->index = host->num_devs;
	hdev->line = block * MK_DOORBELL_BLOCK;
	hdev->num_queues = vdev->num_queues;
	strscpy(hdev->name, vdev->name);

	host->num_devs++;
	return 0;
}

/**
 * mk_virtio_create() - Make the virtio devices an instance was asked with
 * @instance: The instance, which has its channel but has not run
 * @config: What was asked for
 *
 * Return: 0, also if no device was asked for, or a negative error code.
 * mk_virtio_destroy() cleans up in either case.
 */
int mk_virtio_create(struct mk_instance *instance, const struct mk_dt_config *config)
{
	const struct mk_virtio_backend *backend;
	const struct mk_virtio_dev *vdev;
	struct mk_virtio_host *host;
	unsigned int i;
	int ret;

	if (list_empty(&config->virtio_devices))
		return 0;

	host = kzalloc_obj(*host, GFP_KERNEL);
	if (!host)
		return -ENOMEM;

	mutex_init(&host->lock);
	host->instance = instance;
	host->table = mk_virtio_table_alloc();
	if (!host->table) {
		ret = -ENOMEM;
		goto err_free_host;
	}

	list_for_each_entry(vdev, &config->virtio_devices, list) {
		ret = mk_virtio_host_add_dev(host, vdev);
		if (ret)
			goto err_free_table;
	}
	host->table->num_devices = host->num_devs;

	scoped_guard(mutex, &mk_virtio_mutex) {
		instance->virtio_host = host;
		list_add_tail(&host->list, &mk_virtio_hosts);

		guard(mutex)(&host->lock);
		for (i = 0; i < host->num_devs; i++) {
			backend = mk_virtio_find_backend(host->devs[i].device_id);
			if (backend)
				mk_virtio_hdev_bind(&host->devs[i], backend);
		}
	}

	for (i = 0; i < host->num_devs; i++) {
		ret = mk_virtio_ctrl_irq_on(host, i);
		if (ret)
			return ret;
	}
	return 0;

err_free_table:
	mk_virtio_table_free(host->table);
err_free_host:
	kfree(host);
	return ret;
}

/**
 * mk_virtio_memory_changed() - An instance gained or gave up a region
 * @instance: The instance, whose grant has or no longer has the region
 * @start: Physical start of the region
 * @size: Its size
 *
 * When this returns, every started device of the instance reaches the
 * region if it was gained, and none does if it was given up.
 */
void mk_virtio_memory_changed(struct mk_instance *instance, phys_addr_t start,
			      size_t size)
{
	struct mk_virtio_host *host = instance->virtio_host;
	unsigned int i;

	if (!host)
		return;

	guard(mutex)(&host->lock);
	for (i = 0; i < host->num_devs; i++) {
		struct mk_virtio_hdev *hdev = &host->devs[i];

		if (hdev->started && hdev->backend->memory_changed)
			hdev->backend->memory_changed(hdev, start, size);
	}
}

/**
 * mk_virtio_destroy() - Undo mk_virtio_create()
 * @instance: The instance, which may have no virtio devices
 */
void mk_virtio_destroy(struct mk_instance *instance)
{
	struct mk_virtio_host *host = instance->virtio_host;
	unsigned int i;

	if (!host)
		return;

	/* Before the lock its handler takes */
	for (i = 0; i < host->num_devs; i++) {
		if (!host->ctrl_irqs[i])
			continue;
		free_irq(host->ctrl_irqs[i], &host->devs[i]);
		irq_dispose_mapping(host->ctrl_irqs[i]);
	}

	scoped_guard(mutex, &mk_virtio_mutex) {
		scoped_guard(mutex, &host->lock)
			for (i = 0; i < host->num_devs; i++)
				mk_virtio_hdev_unbind(&host->devs[i]);
		list_del(&host->list);
		instance->virtio_host = NULL;
	}

	mk_virtio_table_free(host->table);
	kfree(host);
}

/**
 * mk_virtio_reset() - Put the devices back to how a spawn first finds them
 * @instance: The instance, whose kernel is gone or has not run yet
 */
void mk_virtio_reset(struct mk_instance *instance)
{
	struct mk_virtio_host *host = instance->virtio_host;
	unsigned int i, q;

	if (!host)
		return;

	scoped_guard(mutex, &host->lock)
		for (i = 0; i < host->num_devs; i++)
			mk_virtio_hdev_stop(&host->devs[i]);

	for (i = 0; i < host->num_devs; i++) {
		struct mk_virtio_entry *e = host->devs[i].entry;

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

/**
 * mk_virtio_table_phys() - Where an instance's device table is
 * @instance: The instance
 * @phys: Set to the physical address of the table, if there is one
 *
 * Return: the number of devices in the table, 0 if there is no table.
 */
unsigned int mk_virtio_table_phys(struct mk_instance *instance, phys_addr_t *phys)
{
	struct mk_virtio_host *host = instance->virtio_host;

	if (!host)
		return 0;

	*phys = virt_to_phys(host->table);
	return host->num_devs;
}

/**
 * mk_remove_host_virtio() - Remove the virtio devices the host served
 *
 * For a spawn that fenced its host. The host was their device side, and
 * their table is in its memory, which this kernel may take over as soon as
 * the fence is done.
 */
void mk_remove_host_virtio(void)
{
	struct platform_device *pdev;
	struct device_node *np;

	for_each_compatible_node(np, NULL, "multikernel,virtio") {
		pdev = of_find_device_by_node(np);
		if (!pdev)
			continue;
		of_platform_device_destroy(&pdev->dev, NULL);
		platform_device_put(pdev);
	}
}
