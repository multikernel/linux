// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * Virtio devices served by a process. The device model hands a device
 * to an open file of /dev/mk-virtio, which maps the instance's memory,
 * hears the driver's kicks on eventfds and signals the driver back. The
 * virtqueues are the process's business: nothing here reads one.
 */
#include <linux/completion.h>
#include <linux/eventfd.h>
#include <linux/fs.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/pseudo_fs.h>
#include <linux/slab.h>
#include <linux/uaccess.h>
#include <linux/virtio_config.h>
#include <linux/multikernel.h>
#include <uapi/linux/magic.h>
#include <uapi/linux/multikernel_virtio_user.h>
#include "internal.h"

/* Below the two seconds after which the driver stops waiting for an ack */
#define MK_VIRTIO_USER_ACK_TIMEOUT	HZ

struct mk_vu_event {
	struct mk_virtio_user_event ev;
	struct list_head list;
};

struct mk_vu_file {
	/* Taken inside the device model's locks, never around a user copy */
	struct mutex lock;
	unsigned long claimed;
	struct mk_virtio_hdev *hdev;	/* NULL once the instance is gone */
	struct inode *inode;		/* owns this file's mappings */
	bool started;
	bool dead;			/* did not ack in time */
	bool closing;
	bool stop_pending;
	bool mem_pending;
	bool cfg_pending;
	unsigned long stop_deadline;
	struct completion stop_ack;
	struct completion mem_ack;
	struct completion cfg_ack;
	struct eventfd_ctx __rcu *kick[MK_VIRTIO_MAX_QUEUES];
	unsigned int num_regions;
	struct mk_virtio_user_region regions[MK_VIRTIO_USER_MAX_REGIONS];
	struct list_head events;
	wait_queue_head_t wait;
	struct list_head list;
};

static DEFINE_MUTEX(mk_vu_files_lock);
static LIST_HEAD(mk_vu_files);

static struct vfsmount *mk_vu_mnt;
static int mk_vu_mnt_count;

static int mk_vu_init_fs_context(struct fs_context *fc)
{
	return init_pseudo(fc, ANON_INODE_FS_MAGIC) ? 0 : -ENOMEM;
}

static struct file_system_type mk_vu_fs_type = {
	.name = "mk-virtio",
	.owner = THIS_MODULE,
	.init_fs_context = mk_vu_init_fs_context,
	.kill_sb = kill_anon_super,
};

static void mk_vu_queue_event(struct mk_vu_file *f, u32 type, u64 start, u64 size)
{
	struct mk_vu_event *e = kzalloc_obj(*e, GFP_KERNEL);

	lockdep_assert_held(&f->lock);
	if (!e) {
		/* A process that misses an event cannot keep its side of the contract */
		f->dead = true;
	} else {
		e->ev.type = type;
		e->ev.start = start;
		e->ev.size = size;
		list_add_tail(&e->list, &f->events);
	}
	wake_up_interruptible(&f->wait);
}

static void mk_vu_add_region(struct mk_vu_file *f, u64 start, u64 end)
{
	if (start >= end)
		return;
	if (f->num_regions == MK_VIRTIO_USER_MAX_REGIONS) {
		pr_warn_once("mk-virtio: more than %d memory ranges, the rest stay unmapped\n",
			     MK_VIRTIO_USER_MAX_REGIONS);
		return;
	}
	f->regions[f->num_regions].start = start;
	f->regions[f->num_regions].size = end - start;
	f->num_regions++;
}

/* What the process may map: the instance's memory without its control block */
static void mk_vu_snapshot_regions(struct mk_vu_file *f)
{
	struct mk_instance *instance = f->hdev->instance;
	u64 ctrl_start = instance->ctrl_phys;
	u64 ctrl_end = ctrl_start + MK_CTRL_BLOCK_SIZE;
	struct mk_range *region;

	lockdep_assert_held(&f->lock);
	f->num_regions = 0;
	guard(mutex)(&mk_resources_lock);
	list_for_each_entry(region, &instance->res.memory, list) {
		u64 start = region->res.start;
		u64 end = region->res.end + 1;

		if (ctrl_start >= end || ctrl_end <= start) {
			mk_vu_add_region(f, start, end);
			continue;
		}
		mk_vu_add_region(f, start, ctrl_start);
		mk_vu_add_region(f, ctrl_end, end);
	}
}

static void mk_vu_drop_regions(struct mk_vu_file *f, u64 start, u64 size)
{
	unsigned int i, n = 0;

	lockdep_assert_held(&f->lock);
	for (i = 0; i < f->num_regions; i++) {
		struct mk_virtio_user_region *r = &f->regions[i];

		if (r->start < start + size && start < r->start + r->size)
			continue;
		f->regions[n++] = *r;
	}
	f->num_regions = n;
}

static int mk_vu_bind(struct mk_virtio_hdev *hdev)
{
	struct mk_vu_file *f = hdev->priv;

	guard(mutex)(&f->lock);
	f->hdev = hdev;
	mk_vu_snapshot_regions(f);
	return 0;
}

static void mk_vu_unbind(struct mk_virtio_hdev *hdev)
{
	struct mk_vu_file *f = hdev->priv;

	guard(mutex)(&f->lock);
	f->hdev = NULL;
	wake_up_interruptible(&f->wait);
}

static int mk_vu_start(struct mk_virtio_hdev *hdev)
{
	struct mk_vu_file *f = hdev->priv;

	guard(mutex)(&f->lock);
	if (f->dead || f->closing)
		return -ENODEV;
	mk_vu_snapshot_regions(f);
	f->started = true;
	mk_vu_queue_event(f, MK_VIRTIO_USER_EVENT_START, 0, 0);
	return 0;
}

static void mk_vu_stop_prepare(struct mk_virtio_hdev *hdev)
{
	struct mk_vu_file *f = hdev->priv;

	guard(mutex)(&f->lock);
	if (f->dead || f->closing)
		return;
	reinit_completion(&f->stop_ack);
	f->stop_pending = true;
	f->stop_deadline = jiffies + MK_VIRTIO_USER_ACK_TIMEOUT;
	mk_vu_queue_event(f, MK_VIRTIO_USER_EVENT_STOP, 0, 0);
}

/* True if the process acked before @deadline */
static bool mk_vu_wait_ack(struct completion *ack, unsigned long deadline)
{
	unsigned long now = jiffies;

	if (time_before(now, deadline))
		return wait_for_completion_timeout(ack, deadline - now);
	return try_wait_for_completion(ack);
}

/*
 * When this returns, the process has no mapping of the instance's memory
 * left through this file, whether it cooperated or not.
 */
static void mk_vu_stop(struct mk_virtio_hdev *hdev)
{
	struct mk_vu_file *f = hdev->priv;
	bool acked = true;

	if (READ_ONCE(f->stop_pending))
		acked = mk_vu_wait_ack(&f->stop_ack, f->stop_deadline);

	scoped_guard(mutex, &f->lock) {
		f->started = false;
		f->stop_pending = false;
		if (!acked) {
			pr_warn("mk-virtio: instance %d device %s: no stop ack, cutting the process off\n",
				hdev->instance->id, hdev->name);
			f->dead = true;
		}
		wake_up_interruptible(&f->wait);
	}
	unmap_mapping_range(f->inode->i_mapping, 0, 0, 1);
}

/* Hardirq, under the RCU read side the device model takes around a kick */
static void mk_vu_kick(struct mk_virtio_hdev *hdev, unsigned int queue)
{
	struct mk_vu_file *f = hdev->priv;
	struct eventfd_ctx *ctx = rcu_dereference(f->kick[queue]);

	if (ctx)
		eventfd_signal(ctx);
}

/*
 * The driver waits for its config write to be acked and then reads what
 * the device made of it, so the process gets to answer first.
 */
static void mk_vu_config_written(struct mk_virtio_hdev *hdev)
{
	struct mk_vu_file *f = hdev->priv;
	bool acked;

	scoped_guard(mutex, &f->lock) {
		if (f->dead || f->closing)
			return;
		reinit_completion(&f->cfg_ack);
		f->cfg_pending = true;
		mk_vu_queue_event(f, MK_VIRTIO_USER_EVENT_CONFIG, 0, 0);
	}
	acked = mk_vu_wait_ack(&f->cfg_ack, jiffies + MK_VIRTIO_USER_ACK_TIMEOUT);
	scoped_guard(mutex, &f->lock) {
		f->cfg_pending = false;
		if (acked)
			return;
		pr_warn("mk-virtio: instance %d device %s: no config ack, cutting the process off\n",
			hdev->instance->id, hdev->name);
		f->dead = true;
		wake_up_interruptible(&f->wait);
	}
	unmap_mapping_range(f->inode->i_mapping, 0, 0, 1);
}

static const struct mk_virtio_backend mk_vu_backend = {
	.name = "user",
	.bind = mk_vu_bind,
	.unbind = mk_vu_unbind,
	.start = mk_vu_start,
	.stop_prepare = mk_vu_stop_prepare,
	.stop = mk_vu_stop,
	.kick = mk_vu_kick,
	.config_written = mk_vu_config_written,
};

/**
 * mk_virtio_user_memory_added() - An instance gained a memory region
 * @instance: The instance
 * @start: Physical start of the region
 * @size: Its size
 */
void mk_virtio_user_memory_added(struct mk_instance *instance,
				 phys_addr_t start, size_t size)
{
	struct mk_vu_file *f;

	guard(mutex)(&mk_vu_files_lock);
	list_for_each_entry(f, &mk_vu_files, list) {
		guard(mutex)(&f->lock);
		if (!f->hdev || f->hdev->instance != instance || f->dead)
			continue;
		mk_vu_snapshot_regions(f);
		mk_vu_queue_event(f, MK_VIRTIO_USER_EVENT_MEMORY_ADDED, start, size);
	}
}

/**
 * mk_virtio_user_memory_removing() - An instance is about to lose a region
 * @instance: The instance, which has already given the memory up
 * @start: Physical start of the region
 * @size: Its size
 *
 * When this returns no process maps the region through /dev/mk-virtio.
 */
void mk_virtio_user_memory_removing(struct mk_instance *instance,
				    phys_addr_t start, size_t size)
{
	unsigned long deadline = jiffies + MK_VIRTIO_USER_ACK_TIMEOUT;
	struct mk_vu_file *f;

	guard(mutex)(&mk_vu_files_lock);
	list_for_each_entry(f, &mk_vu_files, list) {
		guard(mutex)(&f->lock);
		if (!f->hdev || f->hdev->instance != instance || f->dead)
			continue;
		mk_vu_drop_regions(f, start, size);
		reinit_completion(&f->mem_ack);
		f->mem_pending = true;
		mk_vu_queue_event(f, MK_VIRTIO_USER_EVENT_MEMORY_REMOVING, start, size);
	}
	list_for_each_entry(f, &mk_vu_files, list) {
		bool acked;

		if (!READ_ONCE(f->mem_pending))
			continue;
		acked = mk_vu_wait_ack(&f->mem_ack, deadline);
		scoped_guard(mutex, &f->lock) {
			f->mem_pending = false;
			if (!acked) {
				pr_warn("mk-virtio: instance %d: no memory ack, cutting a process off\n",
					instance->id);
				f->dead = true;
				wake_up_interruptible(&f->wait);
			}
		}
		if (acked)
			unmap_mapping_range(f->inode->i_mapping, start, size, 1);
		else
			unmap_mapping_range(f->inode->i_mapping, 0, 0, 1);
	}
}

static int mk_vu_open(struct inode *inode, struct file *file)
{
	struct mk_vu_file *f;
	int ret;

	f = kzalloc_obj(*f, GFP_KERNEL);
	if (!f)
		return -ENOMEM;

	ret = simple_pin_fs(&mk_vu_fs_type, &mk_vu_mnt, &mk_vu_mnt_count);
	if (ret)
		goto free;
	/* Its own inode, so that its mappings can be zapped without touching others' */
	f->inode = alloc_anon_inode(mk_vu_mnt->mnt_sb);
	if (IS_ERR(f->inode)) {
		ret = PTR_ERR(f->inode);
		goto unpin;
	}
	mutex_init(&f->lock);
	init_completion(&f->stop_ack);
	init_completion(&f->mem_ack);
	init_completion(&f->cfg_ack);
	INIT_LIST_HEAD(&f->events);
	INIT_LIST_HEAD(&f->list);
	init_waitqueue_head(&f->wait);
	file->f_mapping = f->inode->i_mapping;
	file->private_data = f;
	return nonseekable_open(inode, file);
unpin:
	simple_release_fs(&mk_vu_mnt, &mk_vu_mnt_count);
free:
	kfree(f);
	return ret;
}

static int mk_vu_release(struct inode *inode, struct file *file)
{
	struct mk_vu_file *f = file->private_data;
	struct mk_vu_event *e, *tmp;
	unsigned int q;

	scoped_guard(mutex, &f->lock) {
		f->closing = true;
		/* The driver would otherwise wait on a device nobody serves */
		if (f->hdev && f->started) {
			struct mk_virtio_entry *entry = f->hdev->entry;

			WRITE_ONCE(entry->status, READ_ONCE(entry->status) |
				   VIRTIO_CONFIG_S_NEEDS_RESET);
			mk_virtio_hdev_config_call(f->hdev);
		}
	}
	scoped_guard(mutex, &mk_vu_files_lock)
		list_del(&f->list);
	if (f->claimed)
		mk_virtio_unclaim(&mk_vu_backend, f);

	for (q = 0; q < MK_VIRTIO_MAX_QUEUES; q++) {
		struct eventfd_ctx *ctx = rcu_dereference_protected(f->kick[q], true);

		if (ctx)
			eventfd_ctx_put(ctx);
	}
	list_for_each_entry_safe(e, tmp, &f->events, list)
		kfree(e);
	iput(f->inode);
	simple_release_fs(&mk_vu_mnt, &mk_vu_mnt_count);
	kfree(f);
	return 0;
}

static long mk_vu_attach(struct mk_vu_file *f, void __user *argp)
{
	struct mk_virtio_user_attach attach;
	struct mk_instance *instance;
	char name[MK_VIRTIO_DEV_NAME_LEN];
	int ret;

	if (copy_from_user(&attach, argp, sizeof(attach)))
		return -EFAULT;
	if (attach.reserved ||
	    strnlen(attach.name, sizeof(attach.name)) >= sizeof(name))
		return -EINVAL;
	strscpy(name, attach.name);

	if (test_and_set_bit(0, &f->claimed))
		return -EBUSY;
	instance = mk_instance_find(attach.instance);
	if (!instance) {
		clear_bit(0, &f->claimed);
		return -ENODEV;
	}
	ret = mk_virtio_claim(instance, name, &mk_vu_backend, f);
	mk_instance_put(instance);
	if (ret) {
		clear_bit(0, &f->claimed);
		return ret;
	}
	scoped_guard(mutex, &mk_vu_files_lock)
		list_add_tail(&f->list, &mk_vu_files);
	return 0;
}

/* The device this file serves, or NULL when it may not be touched any more */
static struct mk_virtio_hdev *mk_vu_hdev(struct mk_vu_file *f)
{
	lockdep_assert_held(&f->lock);
	return f->dead ? NULL : f->hdev;
}

static long mk_vu_get_info(struct mk_vu_file *f, void __user *argp)
{
	struct mk_virtio_user_info *info __free(kfree) = kzalloc_obj(*info, GFP_KERNEL);

	if (!info)
		return -ENOMEM;
	scoped_guard(mutex, &f->lock) {
		struct mk_virtio_hdev *hdev = mk_vu_hdev(f);

		if (!hdev)
			return -ENODEV;
		info->device_id = hdev->entry->device_id;
		info->num_queues = hdev->entry->num_queues;
		info->queue_size = hdev->entry->queues[0].num_max;
		info->num_regions = f->num_regions;
		memcpy(info->regions, f->regions, sizeof(info->regions));
	}
	return copy_to_user(argp, info, sizeof(*info)) ? -EFAULT : 0;
}

static long mk_vu_set_device(struct mk_vu_file *f, void __user *argp, bool config_only)
{
	struct mk_virtio_user_device *dev __free(kfree) = memdup_user(argp, sizeof(*dev));
	struct mk_virtio_hdev *hdev;
	struct mk_virtio_entry *entry;

	if (IS_ERR(dev))
		return PTR_ERR(no_free_ptr(dev));
	if (dev->reserved || dev->config_len > MK_VIRTIO_CONFIG_SIZE)
		return -EINVAL;
	if (!config_only && !(dev->features & BIT_ULL(VIRTIO_F_VERSION_1)))
		return -EINVAL;

	guard(mutex)(&f->lock);
	hdev = mk_vu_hdev(f);
	if (!hdev)
		return -ENODEV;
	entry = hdev->entry;
	if (config_only) {
		memcpy(entry->config, dev->config, dev->config_len);
		WRITE_ONCE(entry->config_generation, entry->config_generation + 1);
		mk_virtio_hdev_config_call(hdev);
		return 0;
	}
	/* The driver reads features and config while it probes */
	if (READ_ONCE(entry->status))
		return -EBUSY;
	memcpy(entry->config, dev->config, dev->config_len);
	WRITE_ONCE(entry->device_features, dev->features);
	return 0;
}

static long mk_vu_get_config(struct mk_vu_file *f, void __user *argp)
{
	struct mk_virtio_user_device *dev __free(kfree) = kzalloc_obj(*dev, GFP_KERNEL);

	if (!dev)
		return -ENOMEM;
	scoped_guard(mutex, &f->lock) {
		struct mk_virtio_hdev *hdev = mk_vu_hdev(f);

		if (!hdev)
			return -ENODEV;
		dev->features = READ_ONCE(hdev->entry->device_features);
		dev->config_len = MK_VIRTIO_CONFIG_SIZE;
		memcpy(dev->config, hdev->entry->config, MK_VIRTIO_CONFIG_SIZE);
	}
	return copy_to_user(argp, dev, sizeof(*dev)) ? -EFAULT : 0;
}

static long mk_vu_ack_config(struct mk_vu_file *f, void __user *argp)
{
	struct mk_virtio_user_device *dev __free(kfree) = memdup_user(argp, sizeof(*dev));
	struct mk_virtio_hdev *hdev;

	if (IS_ERR(dev))
		return PTR_ERR(no_free_ptr(dev));
	if (dev->reserved || dev->config_len > MK_VIRTIO_CONFIG_SIZE)
		return -EINVAL;

	guard(mutex)(&f->lock);
	hdev = mk_vu_hdev(f);
	if (!hdev)
		return -ENODEV;
	if (!f->cfg_pending)
		return -EINVAL;
	memcpy(hdev->entry->config, dev->config, dev->config_len);
	complete(&f->cfg_ack);
	return 0;
}

static long mk_vu_set_kick(struct mk_vu_file *f, void __user *argp)
{
	struct mk_virtio_user_kick kick;
	struct eventfd_ctx *ctx = NULL;

	if (copy_from_user(&kick, argp, sizeof(kick)))
		return -EFAULT;
	if (kick.queue >= MK_VIRTIO_MAX_QUEUES)
		return -EINVAL;
	if (kick.fd >= 0) {
		ctx = eventfd_ctx_fdget(kick.fd);
		if (IS_ERR(ctx))
			return PTR_ERR(ctx);
	}
	scoped_guard(mutex, &f->lock) {
		if (!mk_vu_hdev(f)) {
			if (ctx)
				eventfd_ctx_put(ctx);
			return -ENODEV;
		}
		ctx = rcu_replace_pointer(f->kick[kick.queue], ctx,
					  lockdep_is_held(&f->lock));
	}
	if (ctx) {
		synchronize_rcu();
		eventfd_ctx_put(ctx);
	}
	return 0;
}

static long mk_vu_get_queues(struct mk_vu_file *f, void __user *argp)
{
	struct mk_virtio_user_queues *queues __free(kfree) =
		kzalloc_obj(*queues, GFP_KERNEL);
	unsigned int q;

	if (!queues)
		return -ENOMEM;

	scoped_guard(mutex, &f->lock) {
		struct mk_virtio_hdev *hdev = mk_vu_hdev(f);

		if (!hdev)
			return -ENODEV;
		if (!f->started)
			return -EAGAIN;
		queues->features = READ_ONCE(hdev->entry->driver_features);
		for (q = 0; q < hdev->entry->num_queues; q++) {
			struct mk_virtio_queue *vq = &hdev->entry->queues[q];

			queues->queues[q].desc = READ_ONCE(vq->desc);
			queues->queues[q].avail = READ_ONCE(vq->avail);
			queues->queues[q].used = READ_ONCE(vq->used);
			queues->queues[q].num = READ_ONCE(vq->num);
			queues->queues[q].enabled = READ_ONCE(vq->enable);
		}
	}
	return copy_to_user(argp, queues, sizeof(*queues)) ? -EFAULT : 0;
}

static long mk_vu_call(struct mk_vu_file *f, void __user *argp)
{
	struct mk_virtio_hdev *hdev;
	u32 queue;

	if (get_user(queue, (u32 __user *)argp))
		return -EFAULT;
	guard(mutex)(&f->lock);
	hdev = mk_vu_hdev(f);
	if (!hdev)
		return -ENODEV;
	if (queue >= hdev->entry->num_queues)
		return -EINVAL;
	if (!f->started)
		return -EAGAIN;
	mk_virtio_hdev_call(hdev, queue);
	return 0;
}

static long mk_vu_ack(struct mk_vu_file *f, bool *pending, struct completion *ack)
{
	guard(mutex)(&f->lock);
	if (f->dead)
		return -ENODEV;
	if (!*pending)
		return -EINVAL;
	complete(ack);
	return 0;
}

static long mk_vu_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	struct mk_vu_file *f = file->private_data;
	void __user *argp = (void __user *)arg;

	switch (cmd) {
	case MK_VIRTIO_USER_ATTACH:
		return mk_vu_attach(f, argp);
	case MK_VIRTIO_USER_GET_INFO:
		return mk_vu_get_info(f, argp);
	case MK_VIRTIO_USER_SET_DEVICE:
		return mk_vu_set_device(f, argp, false);
	case MK_VIRTIO_USER_SET_CONFIG:
		return mk_vu_set_device(f, argp, true);
	case MK_VIRTIO_USER_SET_KICK:
		return mk_vu_set_kick(f, argp);
	case MK_VIRTIO_USER_GET_QUEUES:
		return mk_vu_get_queues(f, argp);
	case MK_VIRTIO_USER_CALL:
		return mk_vu_call(f, argp);
	case MK_VIRTIO_USER_ACK_STOP:
		return mk_vu_ack(f, &f->stop_pending, &f->stop_ack);
	case MK_VIRTIO_USER_ACK_MEMORY:
		return mk_vu_ack(f, &f->mem_pending, &f->mem_ack);
	case MK_VIRTIO_USER_GET_CONFIG:
		return mk_vu_get_config(f, argp);
	case MK_VIRTIO_USER_ACK_CONFIG:
		return mk_vu_ack_config(f, argp);
	}
	return -ENOTTY;
}

static bool mk_vu_gone(struct mk_vu_file *f)
{
	return f->dead || (f->claimed && !f->hdev);
}

static ssize_t mk_vu_read(struct file *file, char __user *buf, size_t count, loff_t *ppos)
{
	struct mk_vu_file *f = file->private_data;
	struct mk_vu_event *e = NULL;
	int ret;

	if (count < sizeof(e->ev))
		return -EINVAL;
	while (!e) {
		scoped_guard(mutex, &f->lock) {
			e = list_first_entry_or_null(&f->events, struct mk_vu_event, list);
			if (e)
				list_del(&e->list);
			else if (mk_vu_gone(f))
				return -ENODEV;
		}
		if (e)
			break;
		if (file->f_flags & O_NONBLOCK)
			return -EAGAIN;
		ret = wait_event_interruptible(f->wait, !list_empty(&f->events) ||
					       mk_vu_gone(f));
		if (ret)
			return ret;
	}
	ret = copy_to_user(buf, &e->ev, sizeof(e->ev)) ? -EFAULT : sizeof(e->ev);
	kfree(e);
	return ret;
}

static __poll_t mk_vu_poll(struct file *file, poll_table *wait)
{
	struct mk_vu_file *f = file->private_data;
	__poll_t mask = 0;

	poll_wait(file, &f->wait, wait);
	guard(mutex)(&f->lock);
	if (!list_empty(&f->events))
		mask |= EPOLLIN | EPOLLRDNORM;
	if (mk_vu_gone(f))
		mask |= EPOLLHUP;
	return mask;
}

/* A zapped mapping stays gone: the process maps again after the next start */
static vm_fault_t mk_vu_fault(struct vm_fault *vmf)
{
	return VM_FAULT_SIGBUS;
}

static const struct vm_operations_struct mk_vu_vm_ops = {
	.fault = mk_vu_fault,
};

static int mk_vu_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct mk_vu_file *f = file->private_data;
	u64 start = (u64)vma->vm_pgoff << PAGE_SHIFT;
	u64 size = vma->vm_end - vma->vm_start;
	unsigned int i;

	if (!(vma->vm_flags & VM_SHARED))
		return -EINVAL;

	/* Held across the mapping so that a stop zaps either all of it or nothing */
	guard(mutex)(&f->lock);
	if (!mk_vu_hdev(f))
		return -ENODEV;
	if (!f->started)
		return -EAGAIN;
	for (i = 0; i < f->num_regions; i++) {
		struct mk_virtio_user_region *r = &f->regions[i];

		if (start >= r->start && size <= r->size &&
		    start - r->start <= r->size - size)
			break;
	}
	if (i == f->num_regions)
		return -EINVAL;

	vma->vm_ops = &mk_vu_vm_ops;
	return remap_pfn_range(vma, vma->vm_start, vma->vm_pgoff, size,
			       vma->vm_page_prot);
}

static const struct file_operations mk_vu_fops = {
	.owner = THIS_MODULE,
	.open = mk_vu_open,
	.release = mk_vu_release,
	.unlocked_ioctl = mk_vu_ioctl,
	.compat_ioctl = compat_ptr_ioctl,
	.read = mk_vu_read,
	.poll = mk_vu_poll,
	.mmap = mk_vu_mmap,
};

static struct miscdevice mk_vu_misc = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "mk-virtio",
	.fops = &mk_vu_fops,
	.mode = 0600,
};

static int __init mk_virtio_user_init(void)
{
	return misc_register(&mk_vu_misc);
}
device_initcall(mk_virtio_user_init);
