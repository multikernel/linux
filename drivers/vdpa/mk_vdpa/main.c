// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * A vDPA bus driver that serves a device of a spawn's virtio table with a
 * remote-only vDPA device, such as one a process created through VDUSE.
 * The vDPA device named <instance>.<device> serves that device of the
 * instance once bound here.
 */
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

static void mk_vdpa_put(struct mk_vdpa *mdev)
{
	kref_put(&mdev->ref, mk_vdpa_release);
}

static int mk_vdpa_bind(struct mk_virtio_hdev *hdev)
{
	struct mk_vdpa *mdev = hdev->priv;
	struct vdpa_device *vdpa = mdev->vdpa;
	const struct vdpa_config_ops *ops = vdpa->config;
	struct mk_virtio_entry *entry = hdev->entry;
	u16 num_max = ops->get_vq_num_max(vdpa);
	size_t len = ops->get_config_size(vdpa);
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
	return 0;
}

static void mk_vdpa_unbind(struct mk_virtio_hdev *hdev)
{
	struct mk_vdpa *mdev = hdev->priv;

	guard(mutex)(&mdev->lock);
	mdev->hdev = NULL;
}

static int mk_vdpa_start(struct mk_virtio_hdev *hdev)
{
	return -EOPNOTSUPP;
}

static const struct mk_virtio_backend mk_vdpa_backend = {
	.name = "vdpa",
	.bind = mk_vdpa_bind,
	.unbind = mk_vdpa_unbind,
	.start = mk_vdpa_start,
};

static int mk_vdpa_probe(struct vdpa_device *vdpa)
{
	const char *name = dev_name(&vdpa->dev);
	const char *dot = strchr(name, '.');
	struct mk_vdpa *mdev;
	char *instance;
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
	vdpa_set_drvdata(vdpa, mdev);

	ret = mk_virtio_claim_by_name(instance, dot + 1, &mk_vdpa_backend, mdev);
	kfree(instance);
	if (ret)
		mk_vdpa_put(mdev);
	return ret;
}

static void mk_vdpa_remove(struct vdpa_device *vdpa)
{
	struct mk_vdpa *mdev = vdpa_get_drvdata(vdpa);

	mk_virtio_unclaim(&mk_vdpa_backend, mdev);
	mk_vdpa_put(mdev);
}

static struct vdpa_driver mk_vdpa_driver = {
	.driver = {
		.name = "mk_vdpa",
	},
	.probe = mk_vdpa_probe,
	.remove = mk_vdpa_remove,
};
module_vdpa_driver(mk_vdpa_driver);

MODULE_DESCRIPTION("vDPA bus driver for multikernel spawn virtio devices");
MODULE_LICENSE("GPL");
