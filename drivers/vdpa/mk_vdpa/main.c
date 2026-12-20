// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * A vDPA bus driver that serves a device of a spawn's virtio table with a
 * remote-only vDPA device, such as one a process created through VDUSE.
 * The vDPA device named <instance>.<device> serves that device of the
 * instance once bound here.
 */
#include <linux/file.h>
#include <linux/module.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/vdpa.h>
#include <linux/virtio_config.h>
#include "mk_vdpa.h"

static void mk_vdpa_release(struct kref *ref)
{
	kfree(container_of(ref, struct mk_vdpa, ref));
}

void mk_vdpa_put(struct mk_vdpa *mdev)
{
	kref_put(&mdev->ref, mk_vdpa_release);
}

/*
 * Under the device's irq lock, which its reset waits for while the device
 * model holds its own lock: the work does what needs sleeping.
 */
static irqreturn_t mk_vdpa_config_changed(void *data)
{
	struct mk_vdpa *mdev = data;

	schedule_work(&mdev->config_work);
	return IRQ_HANDLED;
}

static void mk_vdpa_config_work(struct work_struct *work)
{
	struct mk_vdpa *mdev = container_of(work, struct mk_vdpa, config_work);
	struct mk_virtio_entry *entry;

	guard(mutex)(&mdev->lock);
	if (!mdev->hdev)
		return;
	entry = mdev->hdev->entry;
	vdpa_get_config(mdev->vdpa, 0, mdev->shadow, mdev->config_len);
	memcpy(entry->config, mdev->shadow, mdev->config_len);
	/* The driver rereads config space when it sees a new generation */
	smp_wmb();
	WRITE_ONCE(entry->config_generation, entry->config_generation + 1);
	mk_virtio_hdev_config_call(mdev->hdev);
}

static int mk_vdpa_bind(struct mk_virtio_hdev *hdev)
{
	struct mk_vdpa *mdev = hdev->priv;
	struct vdpa_device *vdpa = mdev->vdpa;
	const struct vdpa_config_ops *ops = vdpa->config;
	struct mk_virtio_entry *entry = hdev->entry;
	u16 num_max = ops->get_vq_num_max(vdpa);
	size_t len = ops->get_config_size(vdpa);
	struct vdpa_callback cb = {
		.callback = mk_vdpa_config_changed,
		.private = mdev,
	};
	unsigned int q;

	if (ops->get_device_id(vdpa) != entry->device_id ||
	    vdpa->nvqs < hdev->num_queues || len > MK_VIRTIO_CONFIG_SIZE)
		return -EINVAL;

	guard(mutex)(&mdev->lock);
	mdev->hdev = hdev;
	mdev->config_len = len;
	mdev->device_features = ops->get_device_features(vdpa);
	for (q = 0; q < hdev->num_queues; q++)
		entry->queues[q].num_max = min_t(u32, entry->queues[q].num_max, num_max);
	/* The spawn reaches its memory by physical address, never through an IOMMU */
	entry->device_features = mdev->device_features & ~BIT_ULL(VIRTIO_F_ACCESS_PLATFORM);
	vdpa_get_config(vdpa, 0, mdev->shadow, len);
	memcpy(entry->config, mdev->shadow, len);
	ops->set_config_cb(vdpa, &cb);
	return 0;
}

static void mk_vdpa_unbind(struct mk_virtio_hdev *hdev)
{
	struct mk_vdpa *mdev = hdev->priv;
	struct vdpa_callback none = {};

	/* No callback runs once this returns, so no work is queued after the cancel */
	mdev->vdpa->config->set_config_cb(mdev->vdpa, &none);
	cancel_work_sync(&mdev->config_work);
	guard(mutex)(&mdev->lock);
	WRITE_ONCE(mdev->hdev, NULL);
}

/* Under the device's irq lock with bottom halves off: no sleeping */
static irqreturn_t mk_vdpa_vq_call(void *data)
{
	struct mk_vdpa_vq *vq = data;
	struct mk_virtio_hdev *hdev = READ_ONCE(vq->mdev->hdev);

	if (hdev)
		mk_virtio_hdev_call(hdev, vq->index);
	return IRQ_HANDLED;
}

static void mk_vdpa_warn(struct mk_vdpa *mdev)
{
	if (mdev->warned)
		return;
	mdev->warned = true;
	pr_warn("mk_vdpa: %s: device stopped answering\n", dev_name(&mdev->vdpa->dev));
}

/*
 * When this returns the device has stopped and its process maps nothing
 * of the spawn's memory, whether the process answered or not.
 */
static void mk_vdpa_halt(struct mk_vdpa *mdev)
{
	lockdep_assert_held(&mdev->lock);
	mk_vdpa_mem_allow(mdev, NULL);
	if (vdpa_reset(mdev->vdpa, 0))
		mk_vdpa_warn(mdev);
	mk_vdpa_mem_zap(mdev, 0, 0);
	mdev->started = false;
}

/*
 * A request failed while the spawn's driver uses the device. Asking the
 * device to reset would be one more request to wait out within the
 * driver's deadline, so the driver is told to reset it instead.
 */
static void mk_vdpa_fail(struct mk_vdpa *mdev)
{
	struct mk_virtio_entry *entry = mdev->hdev->entry;

	lockdep_assert_held(&mdev->lock);
	mk_vdpa_warn(mdev);
	mk_vdpa_mem_allow(mdev, NULL);
	mk_vdpa_mem_zap(mdev, 0, 0);
	mdev->started = false;
	WRITE_ONCE(entry->status, READ_ONCE(entry->status) | VIRTIO_CONFIG_S_NEEDS_RESET);
	mk_virtio_hdev_config_call(mdev->hdev);
}

static int mk_vdpa_start(struct mk_virtio_hdev *hdev)
{
	struct mk_vdpa *mdev = hdev->priv;
	struct vdpa_device *vdpa = mdev->vdpa;
	const struct vdpa_config_ops *ops = vdpa->config;
	struct mk_virtio_entry *entry = hdev->entry;
	u8 status = READ_ONCE(entry->status);
	unsigned int q;
	int ret;

	guard(mutex)(&mdev->lock);
	ret = vdpa_set_features(vdpa, READ_ONCE(entry->driver_features) |
				(mdev->device_features & BIT_ULL(VIRTIO_F_ACCESS_PLATFORM)));
	if (ret)
		goto fail;
	mk_vdpa_mem_allow(mdev, hdev->instance);
	ret = mk_vdpa_mem_set_map(mdev);
	if (ret)
		goto fail;
	for (q = 0; q < hdev->num_queues; q++) {
		struct mk_virtio_queue *vq = &entry->queues[q];
		struct vdpa_callback cb = {
			.callback = mk_vdpa_vq_call,
			.private = &mdev->vqs[q],
		};

		if (!READ_ONCE(vq->enable))
			continue;
		ops->set_vq_num(vdpa, q, READ_ONCE(vq->num));
		ret = ops->set_vq_address(vdpa, q, READ_ONCE(vq->desc),
					  READ_ONCE(vq->avail), READ_ONCE(vq->used));
		if (ret)
			goto fail;
		ops->set_vq_cb(vdpa, q, &cb);
		ops->set_vq_ready(vdpa, q, true);
	}
	vdpa_set_status(vdpa, status);
	if (ops->get_status(vdpa) != status) {
		ret = -EIO;
		goto fail;
	}
	mdev->started = true;
	return 0;
fail:
	mk_vdpa_fail(mdev);
	return ret;
}

/*
 * The driver waits for its write to be acked and then reads what the
 * device made of it: pass the changed bytes on, then read the space back.
 */
static void mk_vdpa_config_written(struct mk_virtio_hdev *hdev)
{
	struct mk_vdpa *mdev = hdev->priv;
	struct vdpa_device *vdpa = mdev->vdpa;
	struct mk_virtio_entry *entry = hdev->entry;
	u8 config[MK_VIRTIO_CONFIG_SIZE];
	size_t len = mdev->config_len, first, last;

	guard(mutex)(&mdev->lock);
	/* Once: the spawn may keep writing */
	memcpy(config, entry->config, len);
	for (first = 0; first < len && config[first] == mdev->shadow[first]; first++)
		;
	if (first == len)
		return;
	for (last = len - 1; config[last] == mdev->shadow[last]; last--)
		;
	vdpa_set_config(vdpa, first, config + first, last - first + 1);
	if (vdpa->config->get_status(vdpa) & VIRTIO_CONFIG_S_NEEDS_RESET)
		mk_vdpa_fail(mdev);
	vdpa_get_config(vdpa, 0, mdev->shadow, len);
	memcpy(entry->config, mdev->shadow, len);
}

/* Hardirq, under the RCU read side the device model takes around a kick */
static void mk_vdpa_kick(struct mk_virtio_hdev *hdev, unsigned int queue)
{
	struct mk_vdpa *mdev = hdev->priv;

	mdev->vdpa->config->kick_vq(mdev->vdpa, queue);
}

static void mk_vdpa_memory_added(struct mk_virtio_hdev *hdev, phys_addr_t start,
				 size_t size)
{
	struct mk_vdpa *mdev = hdev->priv;

	guard(mutex)(&mdev->lock);
	if (!mdev->started)
		return;
	mk_vdpa_mem_allow(mdev, hdev->instance);
	if (mk_vdpa_mem_set_map(mdev))
		mk_vdpa_fail(mdev);
}

/*
 * The range is already out of what the memory file allows. The process
 * hears of the removal first, so that its I/O on it can end.
 */
static void mk_vdpa_memory_removing(struct mk_virtio_hdev *hdev, phys_addr_t start,
				    size_t size)
{
	struct mk_vdpa *mdev = hdev->priv;
	int ret;

	guard(mutex)(&mdev->lock);
	if (!mdev->started)
		return;
	ret = mk_vdpa_mem_set_map(mdev);
	mk_vdpa_mem_zap(mdev, start, size);
	if (ret)
		mk_vdpa_fail(mdev);
}

static void mk_vdpa_stop(struct mk_virtio_hdev *hdev)
{
	struct mk_vdpa *mdev = hdev->priv;

	guard(mutex)(&mdev->lock);
	mk_vdpa_halt(mdev);
}

static const struct mk_virtio_backend mk_vdpa_backend = {
	.name = "vdpa",
	.bind = mk_vdpa_bind,
	.unbind = mk_vdpa_unbind,
	.start = mk_vdpa_start,
	.stop = mk_vdpa_stop,
	.kick = mk_vdpa_kick,
	.config_written = mk_vdpa_config_written,
	.memory_added = mk_vdpa_memory_added,
	.memory_removing = mk_vdpa_memory_removing,
};

static int mk_vdpa_probe(struct vdpa_device *vdpa)
{
	const char *name = dev_name(&vdpa->dev);
	const char *dot = strchr(name, '.');
	struct mk_vdpa *mdev;
	char *instance;
	unsigned int q;
	int ret;

	/* Spawn memory has no struct page here, and only VDUSE never wants one */
	if (!vdpa->remote)
		return -EOPNOTSUPP;
	if (!dot || dot == name || !dot[1])
		return -ENODEV;

	instance = kstrndup(name, dot - name, GFP_KERNEL);
	mdev = kzalloc_obj(*mdev, GFP_KERNEL);
	if (!instance || !mdev) {
		kfree(instance);
		kfree(mdev);
		return -ENOMEM;
	}
	mdev->vdpa = vdpa;
	kref_init(&mdev->ref);
	mutex_init(&mdev->lock);
	mutex_init(&mdev->mem_lock);
	INIT_WORK(&mdev->config_work, mk_vdpa_config_work);
	for (q = 0; q < MK_VIRTIO_MAX_QUEUES; q++) {
		mdev->vqs[q].mdev = mdev;
		mdev->vqs[q].index = q;
	}
	vdpa_set_drvdata(vdpa, mdev);

	ret = mk_vdpa_mem_create(mdev);
	if (ret) {
		kfree(instance);
		mk_vdpa_put(mdev);
		return ret;
	}
	ret = mk_virtio_claim_by_name(instance, dot + 1, &mk_vdpa_backend, mdev);
	kfree(instance);
	if (ret) {
		fput(mdev->mem);
		mk_vdpa_put(mdev);
	}
	return ret;
}

static void mk_vdpa_remove(struct vdpa_device *vdpa)
{
	struct mk_vdpa *mdev = vdpa_get_drvdata(vdpa);

	mk_virtio_unclaim(&mk_vdpa_backend, mdev);
	fput(mdev->mem);
	mk_vdpa_put(mdev);
}

static struct vdpa_driver mk_vdpa_driver = {
	.driver = {
		.name = "mk_vdpa",
	},
	.probe = mk_vdpa_probe,
	.remove = mk_vdpa_remove,
	/* Below the two seconds after which the spawn's driver stops waiting */
	.max_request_ms = 1000,
};

module_vdpa_driver(mk_vdpa_driver);

MODULE_DESCRIPTION("vDPA bus driver for multikernel spawn virtio devices");
MODULE_LICENSE("GPL");
