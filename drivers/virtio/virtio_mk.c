// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * Virtio transport over a multikernel shared device table. The table
 * entry is plain memory shared with the device-side kernel. Kicks, calls,
 * status requests and config changes are doorbell lines of the channel to
 * that kernel, so each call is an interrupt of its own.
 */
#include <linux/dma-mapping.h>
#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/iopoll.h>
#include <linux/irq.h>
#include <linux/irqdomain.h>
#include <linux/module.h>
#include <linux/multikernel.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/virtio.h>
#include <linux/virtio_config.h>
#include <linux/virtio_ring.h>
#include <uapi/linux/multikernel_virtio.h>

#define MK_VIRTIO_ACK_TIMEOUT_US	(2 * USEC_PER_SEC)

struct mk_virtio {
	struct virtio_device vdev;
	struct platform_device *pdev;
	struct mk_virtio_entry *entry;
	struct mk_virtio_table *table;
	/* In the entry, where the table says the device side put them */
	void *config;
	void *queues;
	u32 config_size;
	u32 queue_size;
	u32 num_queues;
	struct mk_instance *host;
	/* The device's first doorbell line */
	unsigned int line;
	unsigned int irqs[MK_VIRTIO_LINE_CTRL];
	unsigned int config_irq;
	u32 seq;
	u8 status;
	/*
	 * The backend stopped: its table entry and doorbells are memory this
	 * kernel may since have taken over, so nothing is written there and
	 * nobody is waited for.
	 */
	bool gone;
	struct notifier_block stop_nb;
};

#define to_mk_virtio(vd) container_of(vd, struct mk_virtio, vdev)

static struct mk_virtio_queue *mk_virtio_queue(struct mk_virtio *mk,
					       unsigned int index)
{
	return mk->queues + index * mk->queue_size;
}

static bool mk_virtio_gone(struct mk_virtio *mk)
{
	return READ_ONCE(mk->gone);
}

/*
 * Process context only: status writes, config writes and reset come
 * from probe and remove. A backend that never answers leaves status at zero, which is
 * how the virtio core learns the device is not there.
 */
static void mk_virtio_sync(struct mk_virtio *mk)
{
	struct mk_virtio_entry *e = mk->entry;
	u32 ack;

	mk->seq++;
	WRITE_ONCE(e->req_seq, mk->seq);
	/* Setting the line pending orders status and req_seq before it */
	mk_doorbell_ring(mk->host, mk->line + MK_VIRTIO_LINE_CTRL);

	if (read_poll_timeout(READ_ONCE, ack, ack == mk->seq || mk_virtio_gone(mk), 50,
			      MK_VIRTIO_ACK_TIMEOUT_US, false, e->ack_seq)) {
		dev_err(&mk->pdev->dev, "no backend answered\n");
		WRITE_ONCE(e->status, 0);
	}
	/* Whatever the backend changed before acking is read after the ack */
	smp_rmb();
}

static u64 mk_virtio_get_features(struct virtio_device *vdev)
{
	return READ_ONCE(to_mk_virtio(vdev)->entry->device_features);
}

static int mk_virtio_finalize_features(struct virtio_device *vdev)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	vring_transport_features(vdev);
	if (!__virtio_test_bit(vdev, VIRTIO_F_VERSION_1))
		return -EINVAL;
	WRITE_ONCE(mk->entry->driver_features, vdev->features);
	return 0;
}

static void mk_virtio_get(struct virtio_device *vdev, unsigned int offset,
			  void *buf, unsigned int len)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	if (offset + len > mk->config_size)
		return;
	if (mk_virtio_gone(mk)) {
		memset(buf, 0, len);
		return;
	}
	memcpy(buf, mk->config + offset, len);
}

static void mk_virtio_set(struct virtio_device *vdev, unsigned int offset,
			  const void *buf, unsigned int len)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	if (offset + len > mk->config_size || mk_virtio_gone(mk))
		return;
	memcpy(mk->config + offset, buf, len);
	/* Some devices answer a config write in config space, so wait for them */
	WRITE_ONCE(mk->entry->config_written, 1);
	mk_virtio_sync(mk);
}

static u32 mk_virtio_generation(struct virtio_device *vdev)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	return mk_virtio_gone(mk) ? 0 : READ_ONCE(mk->entry->config_generation);
}

static u8 mk_virtio_get_status(struct virtio_device *vdev)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	return mk_virtio_gone(mk) ? mk->status : READ_ONCE(mk->entry->status);
}

static void mk_virtio_set_status(struct virtio_device *vdev, u8 status)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	mk->status = status;
	if (mk_virtio_gone(mk))
		return;
	WRITE_ONCE(mk->entry->status, status);
	mk_virtio_sync(mk);
}

static void mk_virtio_reset(struct virtio_device *vdev)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	mk->status = 0;
	if (mk_virtio_gone(mk))
		return;
	WRITE_ONCE(mk->entry->status, 0);
	mk_virtio_sync(mk);
}

static bool mk_virtio_notify(struct virtqueue *vq)
{
	struct mk_virtio *mk = to_mk_virtio(vq->vdev);

	if (!mk_virtio_gone(mk))
		mk_doorbell_ring(mk->host, mk->line + vq->index);
	return true;
}

static irqreturn_t mk_virtio_config_irq(int irq, void *data)
{
	struct mk_virtio *mk = data;

	virtio_config_changed(&mk->vdev);
	return IRQ_HANDLED;
}

static int mk_virtio_set_vq_affinity(struct virtqueue *vq,
				     const struct cpumask *mask)
{
	struct mk_virtio *mk = to_mk_virtio(vq->vdev);
	unsigned int irq = mk->irqs[vq->index];

	return mask && irq ? irq_set_affinity(irq, mask) : 0;
}

/* Only a managed spread says which CPUs a queue is for */
static const struct cpumask *mk_virtio_get_vq_affinity(struct virtio_device *vdev,
						       int index)
{
	unsigned int irq = to_mk_virtio(vdev)->irqs[index];
	struct irq_data *d = irq ? irq_get_irq_data(irq) : NULL;

	return d && irqd_affinity_is_managed(d) ? irq_data_get_affinity_mask(d) : NULL;
}

static void mk_virtio_del_vq(struct virtqueue *vq)
{
	struct mk_virtio *mk = to_mk_virtio(vq->vdev);
	unsigned int irq = mk->irqs[vq->index];

	if (irq) {
		free_irq(irq, vq);
		irq_dispose_mapping(irq);
		mk->irqs[vq->index] = 0;
	}
	if (!mk_virtio_gone(mk))
		WRITE_ONCE(mk_virtio_queue(mk, vq->index)->enable, 0);
	vring_del_virtqueue(vq);
}

static void mk_virtio_del_vqs(struct virtio_device *vdev)
{
	struct virtqueue *vq, *n;

	list_for_each_entry_safe(vq, n, &vdev->vqs, list)
		mk_virtio_del_vq(vq);
}

static struct virtqueue *mk_virtio_setup_vq(struct virtio_device *vdev,
					    unsigned int index,
					    const struct virtqueue_info *info,
					    const struct irq_affinity_desc *affinity)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);
	struct mk_virtio_queue *q;
	struct virtqueue *vq;
	unsigned int irq;
	u32 num;
	int rc;

	if (index >= mk->num_queues)
		return ERR_PTR(-ENOENT);
	q = mk_virtio_queue(mk, index);
	num = READ_ONCE(q->num_max);
	if (!num)
		return ERR_PTR(-ENOENT);

	vq = vring_create_virtqueue(index, num, PAGE_SIZE, vdev, true, true,
				    info->ctx, mk_virtio_notify, info->callback,
				    info->name);
	if (!vq)
		return ERR_PTR(-ENOMEM);
	vq->num_max = num;

	q->desc = virtqueue_get_desc_addr(vq);
	q->avail = virtqueue_get_avail_addr(vq);
	q->used = virtqueue_get_used_addr(vq);
	q->num = virtqueue_get_vring_size(vq);

	/* A queue nobody waits on is polled and needs no interrupt */
	if (info->callback) {
		irq = mk_doorbell_irq(mk->host, mk->line + index, affinity);
		rc = irq ? request_irq(irq, vring_interrupt, 0,
				       dev_name(&vdev->dev), vq) : -ENOMEM;
		if (rc) {
			if (irq)
				irq_dispose_mapping(irq);
			vring_del_virtqueue(vq);
			return ERR_PTR(rc);
		}
		mk->irqs[index] = irq;
	}
	/* The backend reads the addresses only after enable */
	smp_wmb();
	WRITE_ONCE(q->enable, 1);
	return vq;
}

static int mk_virtio_find_vqs(struct virtio_device *vdev, unsigned int nvqs,
			      struct virtqueue *vqs[],
			      struct virtqueue_info vqs_info[],
			      struct irq_affinity *desc)
{
	struct irq_affinity_desc *masks __free(kfree) = NULL;
	unsigned int i, queue_idx = 0, nirqs = 0;

	for (i = 0; desc && i < nvqs; i++)
		nirqs += vqs_info[i].name && vqs_info[i].callback;
	if (nirqs)
		masks = irq_create_affinity_masks(nirqs, desc);
	nirqs = 0;

	for (i = 0; i < nvqs; i++) {
		const struct virtqueue_info *info = &vqs_info[i];

		if (!info->name) {
			vqs[i] = NULL;
			continue;
		}
		vqs[i] = mk_virtio_setup_vq(vdev, queue_idx++, info,
					    masks && info->callback ?
					    &masks[nirqs++] : NULL);
		if (IS_ERR(vqs[i])) {
			mk_virtio_del_vqs(vdev);
			return PTR_ERR(vqs[i]);
		}
	}
	return 0;
}

static const char *mk_virtio_bus_name(struct virtio_device *vdev)
{
	return "multikernel";
}

static const struct virtio_config_ops mk_virtio_config_ops = {
	.get = mk_virtio_get,
	.set = mk_virtio_set,
	.generation = mk_virtio_generation,
	.get_status = mk_virtio_get_status,
	.set_status = mk_virtio_set_status,
	.reset = mk_virtio_reset,
	.find_vqs = mk_virtio_find_vqs,
	.del_vqs = mk_virtio_del_vqs,
	.get_features = mk_virtio_get_features,
	.finalize_features = mk_virtio_finalize_features,
	.bus_name = mk_virtio_bus_name,
	.set_vq_affinity = mk_virtio_set_vq_affinity,
	.get_vq_affinity = mk_virtio_get_vq_affinity,
};

static void mk_virtio_release(struct device *dev)
{
	kfree(to_mk_virtio(container_of(dev, struct virtio_device, dev)));
}

/*
 * The device side lays out an entry past its fixed fields as it likes and
 * says so in the table header, so that it can grow config space or the
 * number of queues under a driver that was built before.
 */
static int mk_virtio_layout(struct mk_virtio *mk, resource_size_t size)
{
	const struct mk_virtio_table *t = mk->table;
	u32 fixed = offsetof(struct mk_virtio_entry, config);
	u32 num_queues = mk->entry->num_queues;

	if (t->queue_size < sizeof(struct mk_virtio_queue) ||
	    num_queues > MK_VIRTIO_LINE_CTRL ||
	    mk->entry->db_block >= MK_DOORBELL_BLOCKS ||
	    t->config_offset < fixed || t->queues_offset < fixed ||
	    (u64)t->config_offset + t->config_size > size ||
	    t->queues_offset + (u64)num_queues * t->queue_size > size)
		return -EINVAL;

	mk->config = (void *)mk->entry + t->config_offset;
	mk->config_size = t->config_size;
	mk->queues = (void *)mk->entry + t->queues_offset;
	mk->queue_size = t->queue_size;
	mk->num_queues = num_queues;
	mk->line = mk->entry->db_block * MK_VIRTIO_LINES;
	return 0;
}

static int mk_virtio_backend_stopped(struct notifier_block *nb,
				     unsigned long action, void *data)
{
	struct mk_virtio *mk = container_of(nb, struct mk_virtio, stop_nb);

	if (data == mk->host)
		WRITE_ONCE(mk->gone, true);
	return NOTIFY_OK;
}

static int mk_virtio_probe(struct platform_device *pdev)
{
	struct mk_virtio *mk;
	struct resource *res;
	u64 table_phys;
	int rc;

	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res || resource_size(res) < offsetof(struct mk_virtio_entry, config))
		return -EINVAL;
	if (of_property_read_u64(pdev->dev.of_node, "multikernel,table", &table_phys))
		return -EINVAL;

	/* The device takes buffers by physical address, wherever they are */
	rc = dma_set_mask_and_coherent(&pdev->dev, DMA_BIT_MASK(64));
	if (rc)
		return rc;

	mk = kzalloc_obj(*mk, GFP_KERNEL);
	if (!mk)
		return -ENOMEM;
	mk->host = mk_host();
	if (!mk->host) {
		rc = -ENODEV;
		goto free;
	}

	mk->entry = memremap(res->start, resource_size(res), MEMREMAP_WB);
	if (!mk->entry) {
		rc = -ENOMEM;
		goto free;
	}
	if (!mk->entry->device_id) {
		dev_info(&pdev->dev, "empty slot\n");
		rc = -ENODEV;
		goto unmap_entry;
	}
	mk->table = memremap(table_phys, 4096, MEMREMAP_WB);
	if (!mk->table || mk->table->magic != MK_VIRTIO_TABLE_MAGIC ||
	    mk_virtio_layout(mk, resource_size(res))) {
		dev_err(&pdev->dev, "bad table\n");
		rc = -ENODEV;
		goto unmap_table;
	}
	mk->pdev = pdev;
	mk->vdev.dev.parent = &pdev->dev;
	mk->vdev.dev.release = mk_virtio_release;
	mk->vdev.config = &mk_virtio_config_ops;
	mk->vdev.id.device = mk->entry->device_id;
	mk->vdev.id.vendor = mk->entry->vendor_id;
	mk->config_irq = mk_doorbell_irq(mk->host, mk->line + MK_VIRTIO_LINE_CTRL, NULL);
	if (!mk->config_irq) {
		rc = -ENOMEM;
		goto unmap_table;
	}
	platform_set_drvdata(pdev, mk);
	dev_info(&pdev->dev, "device %u, %u queues\n", mk->entry->device_id,
		 mk->num_queues);

	mk->stop_nb.notifier_call = mk_virtio_backend_stopped;
	mk_register_stop_notifier(&mk->stop_nb);
	rc = register_virtio_device(&mk->vdev);
	if (rc)
		goto put;
	/* A config change from before this is still pending on the line */
	rc = request_irq(mk->config_irq, mk_virtio_config_irq, 0,
			 dev_name(&mk->vdev.dev), mk);
	if (rc) {
		get_device(&mk->vdev.dev);
		unregister_virtio_device(&mk->vdev);
		goto put;
	}
	return 0;
put:
	mk_unregister_stop_notifier(&mk->stop_nb);
	irq_dispose_mapping(mk->config_irq);
	memunmap(mk->table);
	memunmap(mk->entry);
	put_device(&mk->vdev.dev);
	return rc;
unmap_table:
	if (mk->table)
		memunmap(mk->table);
unmap_entry:
	memunmap(mk->entry);
free:
	kfree(mk);
	return rc;
}

static void mk_virtio_remove(struct platform_device *pdev)
{
	struct mk_virtio *mk = platform_get_drvdata(pdev);

	/* The driver's remove still needs its calls; ours comes after it */
	get_device(&mk->vdev.dev);
	unregister_virtio_device(&mk->vdev);
	mk_unregister_stop_notifier(&mk->stop_nb);
	free_irq(mk->config_irq, mk);
	irq_dispose_mapping(mk->config_irq);
	memunmap(mk->table);
	memunmap(mk->entry);
	put_device(&mk->vdev.dev);
}

static const struct of_device_id mk_virtio_match[] = {
	{ .compatible = "multikernel,virtio" },
	{},
};
MODULE_DEVICE_TABLE(of, mk_virtio_match);

static struct platform_driver mk_virtio_driver = {
	.probe = mk_virtio_probe,
	.remove = mk_virtio_remove,
	.driver = {
		.name = "virtio_mk",
		.of_match_table = mk_virtio_match,
	},
};
module_platform_driver(mk_virtio_driver);

MODULE_DESCRIPTION("Virtio transport over multikernel shared memory");
MODULE_LICENSE("GPL");
