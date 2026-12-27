// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * A device's window on the spawn's memory: a file whose offset is the
 * physical address. VDUSE hands it to the device process as the file of
 * every IOTLB entry; the process maps it and faults in only what the
 * device allows. Each device has its own file, so stopping one device
 * revokes its mappings without touching the spawn's other devices, and
 * the revocation does not depend on the process.
 */
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_context.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mount.h>
#include <linux/pseudo_fs.h>
#include <linux/slab.h>
#include <linux/vdpa.h>
#include <linux/vhost_iotlb.h>
#include "mk_vdpa.h"

static bool mk_vdpa_mem_allowed(struct mk_vdpa *mdev, u64 start, u64 size)
{
	lockdep_assert_held(&mdev->mem_lock);
	if (!mdev->mem_instance)
		return false;
	guard(rcu)();
	return mk_grant_va(mdev->mem_instance, start, size);
}

/*
 * Pages are inserted at fault time, under the lock a zap takes too: a
 * range taken away and then zapped cannot come back through a mapping
 * that was being set up meanwhile.
 */
static vm_fault_t mk_vdpa_mem_fault(struct vm_fault *vmf)
{
	struct mk_vdpa *mdev = vmf->vma->vm_file->private_data;

	guard(mutex)(&mdev->mem_lock);
	if (!mk_vdpa_mem_allowed(mdev, PFN_PHYS(vmf->pgoff), PAGE_SIZE))
		return VM_FAULT_SIGBUS;
	return vmf_insert_pfn(vmf->vma, vmf->address, vmf->pgoff);
}

static const struct vm_operations_struct mk_vdpa_mem_vm_ops = {
	.fault = mk_vdpa_mem_fault,
};

static int mk_vdpa_mem_mmap(struct file *file, struct vm_area_struct *vma)
{
	struct mk_vdpa *mdev = file->private_data;

	if (!(vma->vm_flags & VM_SHARED))
		return -EINVAL;
	scoped_guard(mutex, &mdev->mem_lock) {
		if (!mk_vdpa_mem_allowed(mdev, PFN_PHYS(vma->vm_pgoff),
					 vma->vm_end - vma->vm_start))
			return -EINVAL;
	}
	vm_flags_set(vma, VM_PFNMAP | VM_DONTEXPAND | VM_DONTDUMP);
	vma->vm_ops = &mk_vdpa_mem_vm_ops;
	return 0;
}

static struct vfsmount *mk_vdpa_mnt;
static int mk_vdpa_mnt_count;

static int mk_vdpa_init_fs_context(struct fs_context *fc)
{
	return init_pseudo(fc, 0x6d6b7664) ? 0 : -ENOMEM;
}

static struct file_system_type mk_vdpa_fs_type = {
	.name = "mk_vdpa",
	.owner = THIS_MODULE,
	.init_fs_context = mk_vdpa_init_fs_context,
	.kill_sb = kill_anon_super,
};

static int mk_vdpa_mem_release(struct inode *inode, struct file *file)
{
	mk_vdpa_put(file->private_data);
	simple_release_fs(&mk_vdpa_mnt, &mk_vdpa_mnt_count);
	return 0;
}

static const struct file_operations mk_vdpa_mem_fops = {
	.owner = THIS_MODULE,
	.mmap = mk_vdpa_mem_mmap,
	.release = mk_vdpa_mem_release,
};

/*
 * The file keeps @mdev until the last of VDUSE and the process lets go of
 * it. Its inode is its own, so zapping its mappings touches no other file.
 * It comes from a mount of ours, as one of anon_inode_create_getfile() is
 * subject to the LSM, whose policy would have to know this driver.
 */
int mk_vdpa_mem_create(struct mk_vdpa *mdev)
{
	struct inode *inode;
	struct file *file;
	int ret;

	ret = simple_pin_fs(&mk_vdpa_fs_type, &mk_vdpa_mnt, &mk_vdpa_mnt_count);
	if (ret)
		return ret;
	inode = alloc_anon_inode(mk_vdpa_mnt->mnt_sb);
	if (IS_ERR(inode)) {
		ret = PTR_ERR(inode);
		goto err_release;
	}
	file = alloc_file_pseudo(inode, mk_vdpa_mnt, "[mk_vdpa]", O_RDWR,
				 &mk_vdpa_mem_fops);
	if (IS_ERR(file)) {
		ret = PTR_ERR(file);
		goto err_iput;
	}
	/* Dropped with the file */
	__module_get(THIS_MODULE);
	file->private_data = mdev;
	kref_get(&mdev->ref);
	mdev->mem = file;
	return 0;

err_iput:
	iput(inode);
err_release:
	simple_release_fs(&mk_vdpa_mnt, &mk_vdpa_mnt_count);
	return ret;
}

/* What the device may reach: the instance's memory, or with NULL nothing */
void mk_vdpa_mem_allow(struct mk_vdpa *mdev, struct mk_instance *instance)
{
	guard(mutex)(&mdev->mem_lock);
	mdev->mem_instance = instance;
}

/* Of what is no longer allowed; @size 0 is everything */
void mk_vdpa_mem_zap(struct mk_vdpa *mdev, phys_addr_t start, u64 size)
{
	guard(mutex)(&mdev->mem_lock);
	unmap_mapping_range(mdev->mem->f_mapping, start, size, 1);
}

/* The instance's memory now, which may have grown since it was counted */
static int mk_vdpa_mem_ranges(struct mk_instance *instance, struct range **ranges,
			      unsigned int *nr)
{
	unsigned int max = 0, got;

	*ranges = NULL;
	for (;;) {
		got = mk_grant_ranges(instance, *ranges, max);
		if (got <= max) {
			*nr = got;
			return 0;
		}
		kfree(*ranges);
		max = got;
		*ranges = kcalloc(max, sizeof(**ranges), GFP_KERNEL);
		if (!*ranges)
			return -ENOMEM;
	}
}

/* Tell the device what is allowed now, as an IOTLB of IOVA = physical */
int mk_vdpa_mem_set_map(struct mk_vdpa *mdev)
{
	struct vhost_iotlb *iotlb = vhost_iotlb_alloc(0, 0);
	struct vdpa_map_file *files = NULL;
	struct range *ranges = NULL;
	unsigned int i, nr = 0;
	int ret = -ENOMEM;

	if (!iotlb || mk_vdpa_mem_ranges(mdev->hdev->instance, &ranges, &nr))
		goto out;
	files = kcalloc(nr, sizeof(*files), GFP_KERNEL);
	if (!files)
		goto out;
	for (i = 0; i < nr; i++) {
		files[i].file = mdev->mem;
		files[i].offset = ranges[i].start;
		ret = vhost_iotlb_add_range_ctx(iotlb, ranges[i].start, ranges[i].end,
						ranges[i].start, VHOST_MAP_RW, &files[i]);
		if (ret)
			goto out;
	}
	ret = mdev->vdpa->config->set_map(mdev->vdpa, 0, iotlb);
out:
	if (iotlb)
		vhost_iotlb_free(iotlb);
	kfree(files);
	kfree(ranges);
	return ret;
}
