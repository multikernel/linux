/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 */
#ifndef _MK_VDPA_H
#define _MK_VDPA_H

#include <linux/kref.h>
#include <linux/mutex.h>
#include <linux/types.h>
#include <linux/workqueue.h>
#include <linux/multikernel.h>
#include <uapi/linux/multikernel_virtio.h>

#include <linux/range.h>

#define MK_VDPA_MAX_RANGES	32

struct file;
struct vdpa_device;
struct mk_vdpa;

struct mk_vdpa_vq {
	struct mk_vdpa *mdev;
	u16 index;
};

struct mk_vdpa {
	struct vdpa_device *vdpa;
	struct kref ref;
	/* Taken inside the device model's host lock, never around it */
	struct mutex lock;
	struct mk_virtio_hdev *hdev;	/* NULL once unbound */
	bool started;
	bool warned;
	u64 device_features;
	size_t config_len;
	/* The config space as last read from the device */
	u8 shadow[MK_VIRTIO_CONFIG_SIZE];
	/* The device changed its config space */
	struct work_struct config_work;
	struct mk_vdpa_vq vqs[MK_VIRTIO_MAX_QUEUES];

	/* The spawn's memory as the device process maps it */
	struct file *mem;
	/* Never held across a request to the device: its process maps meanwhile */
	struct mutex mem_lock;
	unsigned int nr_ranges;
	struct range ranges[MK_VDPA_MAX_RANGES];
};

void mk_vdpa_put(struct mk_vdpa *mdev);

int mk_vdpa_mem_create(struct mk_vdpa *mdev);
void mk_vdpa_mem_allow(struct mk_vdpa *mdev, const struct range *ranges,
		       unsigned int nr);
void mk_vdpa_mem_allow_instance(struct mk_vdpa *mdev);
void mk_vdpa_mem_drop(struct mk_vdpa *mdev, phys_addr_t start, u64 size);
void mk_vdpa_mem_zap(struct mk_vdpa *mdev, phys_addr_t start, u64 size);
int mk_vdpa_mem_set_map(struct mk_vdpa *mdev);

#endif /* _MK_VDPA_H */
