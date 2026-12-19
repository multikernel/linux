/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 */
#ifndef _MK_VDPA_H
#define _MK_VDPA_H

#include <linux/kref.h>
#include <linux/mutex.h>
#include <linux/types.h>
#include <linux/multikernel.h>
#include <uapi/linux/multikernel_virtio.h>

struct vdpa_device;

struct mk_vdpa {
	struct vdpa_device *vdpa;
	struct kref ref;
	/* Taken inside the device model's host lock, never around it */
	struct mutex lock;
	struct mk_virtio_hdev *hdev;	/* NULL once unbound */
	bool started;
	u64 device_features;
	size_t config_len;
	/* The config space as last read from the device */
	u8 shadow[MK_VIRTIO_CONFIG_SIZE];
};

#endif /* _MK_VDPA_H */
