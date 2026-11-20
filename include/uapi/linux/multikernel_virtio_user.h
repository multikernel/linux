/* SPDX-License-Identifier: GPL-2.0-only WITH Linux-syscall-note */
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * /dev/mk-virtio: serve one virtio device of a multikernel instance from
 * a process. One open file serves one device.
 */
#ifndef _UAPI_LINUX_MULTIKERNEL_VIRTIO_USER_H
#define _UAPI_LINUX_MULTIKERNEL_VIRTIO_USER_H

#include <linux/ioctl.h>
#include <linux/types.h>
#include <linux/multikernel_virtio.h>

#define MK_VIRTIO_USER_NAME_LEN		32
#define MK_VIRTIO_USER_MAX_REGIONS	32

struct mk_virtio_user_attach {
	__u32 instance;
	__u32 reserved;
	char name[MK_VIRTIO_USER_NAME_LEN];
};

struct mk_virtio_user_region {
	__u64 start;		/* physical; also the mmap offset */
	__u64 size;
};

struct mk_virtio_user_info {
	__u32 device_id;
	__u32 num_queues;
	__u32 queue_size;
	__u32 num_regions;
	struct mk_virtio_user_region regions[MK_VIRTIO_USER_MAX_REGIONS];
};

struct mk_virtio_user_device {
	__u64 features;
	__u32 config_len;	/* at most MK_VIRTIO_CONFIG_SIZE */
	__u32 reserved;
	__u8 config[MK_VIRTIO_CONFIG_SIZE];
};

struct mk_virtio_user_kick {
	__u32 queue;
	__s32 fd;		/* eventfd, -1 removes */
};

struct mk_virtio_user_queue {
	__u64 desc;
	__u64 avail;
	__u64 used;
	__u32 num;
	__u32 enabled;
};

struct mk_virtio_user_queues {
	__u64 features;		/* negotiated */
	struct mk_virtio_user_queue queues[MK_VIRTIO_MAX_QUEUES];
};

enum {
	MK_VIRTIO_USER_EVENT_START = 1,
	MK_VIRTIO_USER_EVENT_STOP,
	MK_VIRTIO_USER_EVENT_MEMORY_ADDED,
	MK_VIRTIO_USER_EVENT_MEMORY_REMOVING,
	MK_VIRTIO_USER_EVENT_CONFIG,	/* the driver wrote config space */
};

/* One per read() */
struct mk_virtio_user_event {
	__u32 type;
	__u32 reserved;
	__u64 start;		/* MEMORY_* only */
	__u64 size;
};

#define MK_VIRTIO_USER_ATTACH		_IOW('M', 0x40, struct mk_virtio_user_attach)
#define MK_VIRTIO_USER_GET_INFO		_IOR('M', 0x41, struct mk_virtio_user_info)
#define MK_VIRTIO_USER_SET_DEVICE	_IOW('M', 0x42, struct mk_virtio_user_device)
#define MK_VIRTIO_USER_SET_CONFIG	_IOW('M', 0x43, struct mk_virtio_user_device)
#define MK_VIRTIO_USER_SET_KICK		_IOW('M', 0x44, struct mk_virtio_user_kick)
#define MK_VIRTIO_USER_GET_QUEUES	_IOR('M', 0x45, struct mk_virtio_user_queues)
#define MK_VIRTIO_USER_CALL		_IOW('M', 0x46, __u32)
#define MK_VIRTIO_USER_ACK_STOP		_IO('M', 0x47)
#define MK_VIRTIO_USER_ACK_MEMORY	_IO('M', 0x48)
#define MK_VIRTIO_USER_GET_CONFIG	_IOR('M', 0x49, struct mk_virtio_user_device)
/* Writes the device's answer into config space and lets the driver read it */
#define MK_VIRTIO_USER_ACK_CONFIG	_IOW('M', 0x4a, struct mk_virtio_user_device)

#endif
