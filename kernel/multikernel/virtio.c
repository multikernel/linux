// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 */
#include <linux/kernel.h>
#include <linux/libfdt.h>
#include <linux/slab.h>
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

static mk_phys_cpu_t mk_virtio_doorbell_cpu(void)
{
	if (mk_self->ipi_target != MK_PHYS_CPU_INVALID)
		return mk_self->ipi_target;
	return mk_cpu_set_first(mk_self->cpus);
}

int mk_virtio_table_alloc(struct mk_instance *instance)
{
	struct mk_virtio_table *table;
	struct mk_virtio_dev *vdev;
	int i = 0;

	if (instance->virtio_table)
		return 0;

	list_for_each_entry(vdev, &instance->virtio_devices, list) {
		int block = mk_doorbell_block_alloc(instance);

		if (block < 0)
			return block;
		vdev->db_block = block;
	}

	table = mk_instance_ctrl_alloc(instance, MK_VIRTIO_TABLE_SIZE, PAGE_SIZE);
	if (!table)
		return -ENOMEM;

	memset(table, 0, MK_VIRTIO_TABLE_SIZE);
	table->magic = MK_VIRTIO_TABLE_MAGIC;
	table->version = MK_VIRTIO_TABLE_VERSION;
	table->entry_size = MK_VIRTIO_ENTRY_SIZE;
	table->config_offset = offsetof(struct mk_virtio_entry, config);
	table->config_size = MK_VIRTIO_CONFIG_SIZE;
	table->queues_offset = offsetof(struct mk_virtio_entry, queues);
	table->queue_size = sizeof(struct mk_virtio_queue);
	table->num_devices = instance->virtio_device_count;
	table->doorbell_cpu = mk_virtio_doorbell_cpu();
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
		e->kick_pending = 0;
		e->call_pending = 0;
		e->ctrl_pending = 0;
		e->config_written = 0;
		for (q = 0; q < MK_VIRTIO_MAX_QUEUES; q++) {
			e->queues[q].desc = 0;
			e->queues[q].avail = 0;
			e->queues[q].used = 0;
			e->queues[q].num = 0;
			e->queues[q].enable = 0;
			e->queues[q].call_cpu = 0;
		}
	}
}

int mk_virtio_emit_nodes(struct mk_instance *instance, void *fdt)
{
	struct mk_virtio_table *table = instance->virtio_table;
	phys_addr_t base;
	int i, ret;

	if (!table)
		return 0;

	base = instance->ctrl_phys + ((void *)table - instance->ctrl_va);
	for (i = 0; i < table->num_devices; i++) {
		u64 phys = base + MK_VIRTIO_ENTRY_OFFSET(i);
		fdt64_t reg[2] = { cpu_to_fdt64(phys), cpu_to_fdt64(MK_VIRTIO_ENTRY_SIZE) };
		char name[32];

		snprintf(name, sizeof(name), "virtio@%llx", phys);
		ret = fdt_begin_node(fdt, name);
		if (!ret)
			ret = fdt_property_string(fdt, "compatible", "multikernel,virtio");
		if (!ret)
			ret = fdt_property(fdt, "reg", reg, sizeof(reg));
		if (!ret)
			ret = fdt_property_u64(fdt, "multikernel,table", base);
		if (!ret)
			ret = fdt_end_node(fdt);
		if (ret)
			return ret;
	}
	return 0;
}
