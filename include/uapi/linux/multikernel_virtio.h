/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
#ifndef _UAPI_LINUX_MULTIKERNEL_VIRTIO_H
#define _UAPI_LINUX_MULTIKERNEL_VIRTIO_H

#include <linux/types.h>

/*
 * Shared device table between a device-side kernel and a spawn.
 * Little endian, naturally aligned. Never reorder, only take fields
 * from reserved space.
 *
 * The fields of the table header and of an entry up to its config space
 * are the contract. Where config space and the queues of an entry are,
 * and how large, is the device side's choice, which the table header
 * tells the driver: the sizes below are what this device side uses, and
 * it may grow them without the driver being rebuilt. An entry is a page,
 * and what the config space leaves of it goes to the queues.
 */
#define MK_VIRTIO_TABLE_MAGIC	0x4f495456U	/* "VTIO" */
#define MK_VIRTIO_TABLE_VERSION	1
#define MK_VIRTIO_MAX_DEVICES	16
#define MK_VIRTIO_MAX_QUEUES	56
#define MK_VIRTIO_CONFIG_SIZE	256
#define MK_VIRTIO_ENTRY_SIZE	4096
#define MK_VIRTIO_TABLE_SIZE	(4096 + MK_VIRTIO_MAX_DEVICES * MK_VIRTIO_ENTRY_SIZE)
#define MK_VIRTIO_ENTRY_OFFSET(i)	(4096 + (i) * MK_VIRTIO_ENTRY_SIZE)

/*
 * A device has a block of 64 doorbell lines of the link between the two
 * kernels, with the same numbers in both directions. Line q of the block
 * is queue q: the driver's kick one way, the device's call the other. The
 * last line is the driver's request to look at status one way and the
 * device's config change the other.
 */
#define MK_VIRTIO_LINES		64
#define MK_VIRTIO_LINE_CTRL	63

/* call_pending bit meaning "config changed" rather than a queue */
#define MK_VIRTIO_CALL_CONFIG	63

struct mk_virtio_queue {
	__u64 desc;		/* physical, driver writes */
	__u64 avail;
	__u64 used;
	__u32 num_max;		/* device writes at table fill */
	__u32 num;		/* driver writes */
	__u32 enable;		/* driver writes 1 when the queue is ready */
	__u32 reserved;
	__u64 call_cpu;		/* physical CPU the backend IPIs for this queue */
	__u64 reserved2[2];
};

struct mk_virtio_entry {
	__u32 device_id;	/* virtio device id, 0 = empty slot */
	__u32 vendor_id;
	__u32 num_queues;
	__u32 db_block;		/* the device's block of doorbell lines */
	__u64 device_features;	/* backend writes before the driver probes */
	__u64 driver_features;	/* driver writes at finalize_features */
	__u32 status;		/* driver writes; backend clears FEATURES_OK to refuse */
	__u32 config_generation;/* backend bumps after changing config */
	__u32 req_seq;		/* driver bumps after a status or reset write */
	__u32 ack_seq;		/* backend copies req_seq after acting */
	__u64 kick_pending;	/* bit q: driver kicked queue q */
	__u64 call_pending;	/* bit q: backend signalled queue q; bit 63: config */
	__u32 ctrl_pending;	/* driver rang the doorbell for a req_seq change */
	__u32 config_written;	/* driver wrote config and bumped req_seq; backend clears */
	__u32 reserved1[14];
	/* A driver finds the rest through the table header */
	__u8  config[MK_VIRTIO_CONFIG_SIZE];
	struct mk_virtio_queue queues[MK_VIRTIO_MAX_QUEUES];
	__u8  reserved2[128];
};

struct mk_virtio_table {
	__u32 magic;
	__u32 version;
	__u32 num_devices;
	__u32 entry_size;
	__u64 doorbell_cpu;	/* physical CPU the driver IPIs for kicks and ctrl */
	__u32 device_instance;	/* instance id of the device side */
	__u32 config_offset;	/* of config space in an entry */
	__u32 config_size;
	__u32 queues_offset;	/* of the queue array in an entry */
	__u32 queue_size;	/* of one element of it */
	__u32 reserved[1013];
};

#endif
