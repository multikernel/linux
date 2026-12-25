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
	struct mk_virtio_entry *entry;
	/* In the entry, where the table says the device side put them */
	void *config;
	void *queues;
	u32 config_size;
	u32 queue_size;
	u32 num_queues;
	/* The device's first doorbell line */
	unsigned int line;
	unsigned int irqs[MK_VIRTIO_LINE_CTRL];
	unsigned int config_irq;
	u32 seq;
};

#define to_mk_virtio(vd) container_of(vd, struct mk_virtio, vdev)

static struct mk_virtio_queue *mk_virtio_queue(struct mk_virtio *mk,
					       unsigned int index)
{
	return mk->queues + index * mk->queue_size;
}

/*
 * Process context only: status writes, config writes and reset come from
 * probe and remove. A backend that never answers leaves status at zero,
 * which is how the virtio core learns the device is not there. A fenced
 * host answers nothing, and its devices are being removed.
 */
static void mk_virtio_sync(struct mk_virtio *mk)
{
	struct mk_virtio_entry *e = mk->entry;
	u32 ack;

	mk->seq++;
	WRITE_ONCE(e->req_seq, mk->seq);
	/* Setting the line pending orders status and req_seq before it */
	mk_doorbell_ring(mk_parent(), mk->line + MK_VIRTIO_LINE_CTRL);

	if (read_poll_timeout(READ_ONCE, ack, ack == mk->seq || mk_host_fenced(), 50,
			      MK_VIRTIO_ACK_TIMEOUT_US, false, e->ack_seq)) {
		dev_err(mk->vdev.dev.parent, "no backend answered\n");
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
	memcpy(buf, mk->config + offset, len);
}

static void mk_virtio_set(struct virtio_device *vdev, unsigned int offset,
			  const void *buf, unsigned int len)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	if (offset + len > mk->config_size)
		return;
	memcpy(mk->config + offset, buf, len);
	/* Some devices answer a config write in config space, so wait for them */
	WRITE_ONCE(mk->entry->config_written, 1);
	mk_virtio_sync(mk);
}

static u32 mk_virtio_generation(struct virtio_device *vdev)
{
	return READ_ONCE(to_mk_virtio(vdev)->entry->config_generation);
}

static u8 mk_virtio_get_status(struct virtio_device *vdev)
{
	return READ_ONCE(to_mk_virtio(vdev)->entry->status);
}

static void mk_virtio_set_status(struct virtio_device *vdev, u8 status)
{
	struct mk_virtio *mk = to_mk_virtio(vdev);

	WRITE_ONCE(mk->entry->status, status);
	mk_virtio_sync(mk);
}

static void mk_virtio_reset(struct virtio_device *vdev)
{
	mk_virtio_set_status(vdev, 0);
}

/*
 * Returns the interrupt or a negative error code. If the line was rung
 * before, the interrupt is taken now.
 */
static int mk_virtio_request_line(struct mk_virtio *mk, unsigned int line,
				  const struct irq_affinity_desc *affinity,
				  irq_handler_t handler, void *data)
{
	unsigned int irq;
	int rc;

	irq = mk_doorbell_irq(mk_parent(), mk->line + line, affinity);
	if (!irq)
		return -ENOMEM;
	rc = request_irq(irq, handler, 0, dev_name(&mk->vdev.dev), data);
	if (rc) {
		irq_dispose_mapping(irq);
		return rc;
	}
	return irq;
}

static void mk_virtio_free_line(unsigned int irq, void *data)
{
	free_irq(irq, data);
	irq_dispose_mapping(irq);
}

static bool mk_virtio_notify(struct virtqueue *vq)
{
	struct mk_virtio *mk = to_mk_virtio(vq->vdev);

	mk_doorbell_ring(mk_parent(), mk->line + vq->index);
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

	if (mk->irqs[vq->index]) {
		mk_virtio_free_line(mk->irqs[vq->index], vq);
		mk->irqs[vq->index] = 0;
	}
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
	u32 num;
	int irq;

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
		irq = mk_virtio_request_line(mk, index, affinity, vring_interrupt, vq);
		if (irq < 0) {
			vring_del_virtqueue(vq);
			return ERR_PTR(irq);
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
static int mk_virtio_layout(struct mk_virtio *mk, const struct mk_virtio_table *t,
			    resource_size_t size)
{
	u32 fixed = offsetof(struct mk_virtio_entry, config);
	u32 num_queues = mk->entry->num_queues;

	if (t->magic != MK_VIRTIO_TABLE_MAGIC ||
	    t->queue_size < sizeof(struct mk_virtio_queue) ||
	    num_queues > MK_VIRTIO_LINE_CTRL ||
	    mk->entry->db_block >= MK_DOORBELL_BLOCKS ||
	    t->config_offset < fixed || t->queues_offset < fixed ||
	    (u64)t->config_offset + t->config_size > size ||
	    t->queues_offset + (u64)num_queues * t->queue_size > size)
		return -ENODEV;

	mk->config = (void *)mk->entry + t->config_offset;
	mk->config_size = t->config_size;
	mk->queues = (void *)mk->entry + t->queues_offset;
	mk->queue_size = t->queue_size;
	mk->num_queues = num_queues;
	mk->line = mk->entry->db_block * MK_VIRTIO_LINES;
	return 0;
}

/* The virtio core still looks at a device it has just unregistered */
static void mk_virtio_unregister(struct mk_virtio *mk)
{
	get_device(&mk->vdev.dev);
	unregister_virtio_device(&mk->vdev);
	put_device(&mk->vdev.dev);
}

static int mk_virtio_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	struct mk_virtio_table *table;
	struct mk_virtio_entry *entry;
	struct mk_virtio *mk;
	struct resource *res;
	u64 table_phys;
	int rc;

	if (!mk_parent())
		return -ENODEV;

	res = platform_get_resource(pdev, IORESOURCE_MEM, 0);
	if (!res || resource_size(res) < offsetof(struct mk_virtio_entry, config))
		return -EINVAL;
	if (of_property_read_u64(dev->of_node, "multikernel,table", &table_phys))
		return -EINVAL;

	/* The device takes buffers by physical address, wherever they are */
	rc = dma_set_mask_and_coherent(dev, DMA_BIT_MASK(64));
	if (rc)
		return rc;

	entry = devm_memremap(dev, res->start, resource_size(res), MEMREMAP_WB);
	if (IS_ERR(entry))
		return PTR_ERR(entry);
	if (!entry->device_id) {
		dev_info(dev, "empty slot\n");
		return -ENODEV;
	}

	mk = kzalloc_obj(*mk, GFP_KERNEL);
	if (!mk)
		return -ENOMEM;
	mk->entry = entry;
	mk->vdev.dev.parent = dev;
	mk->vdev.dev.release = mk_virtio_release;
	mk->vdev.config = &mk_virtio_config_ops;
	mk->vdev.id.device = entry->device_id;
	mk->vdev.id.vendor = entry->vendor_id;

	table = memremap(table_phys, sizeof(*table), MEMREMAP_WB);
	if (!table) {
		rc = -ENOMEM;
		goto free;
	}
	rc = mk_virtio_layout(mk, table, resource_size(res));
	memunmap(table);
	if (rc) {
		dev_err(dev, "bad table\n");
		goto free;
	}

	platform_set_drvdata(pdev, mk);
	dev_info(dev, "device %u, %u queues\n", entry->device_id, mk->num_queues);

	rc = register_virtio_device(&mk->vdev);
	if (rc) {
		put_device(&mk->vdev.dev);
		return rc;
	}

	rc = mk_virtio_request_line(mk, MK_VIRTIO_LINE_CTRL, NULL,
				    mk_virtio_config_irq, mk);
	if (rc < 0) {
		mk_virtio_unregister(mk);
		return rc;
	}
	mk->config_irq = rc;
	return 0;

free:
	kfree(mk);
	return rc;
}

static void mk_virtio_remove(struct platform_device *pdev)
{
	struct mk_virtio *mk = platform_get_drvdata(pdev);

	/* Whoever waits for an answer must give up, or the removal waits too */
	if (mk_host_fenced())
		virtio_break_device(&mk->vdev);

	mk_virtio_free_line(mk->config_irq, mk);
	mk_virtio_unregister(mk);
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
