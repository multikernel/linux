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
#include <linux/anon_inodes.h>
#include <linux/fs.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <linux/vdpa.h>
#include <linux/vhost_iotlb.h>
#include "mk_vdpa.h"

static bool mk_vdpa_mem_allowed(struct mk_vdpa *mdev, u64 start, u64 size)
{
	struct range want = { .start = start, .end = start + size - 1 };
	unsigned int i;

	lockdep_assert_held(&mdev->mem_lock);
	if (!size || want.end < start)
		return false;
	for (i = 0; i < mdev->nr_ranges; i++)
		if (range_contains(&mdev->ranges[i], &want))
			return true;
	return false;
}

/*
 * Pages are inserted at fault time, under the lock that also changes what
 * is allowed: a range taken away and zapped cannot come back through a
 * mapping that was being set up meanwhile.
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

static int mk_vdpa_mem_release(struct inode *inode, struct file *file)
{
	mk_vdpa_put(file->private_data);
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
 */
int mk_vdpa_mem_create(struct mk_vdpa *mdev)
{
	struct file *file;

	file = anon_inode_create_getfile("[mk_vdpa]", &mk_vdpa_mem_fops, mdev,
					 O_RDWR, NULL);
	if (IS_ERR(file))
		return PTR_ERR(file);
	kref_get(&mdev->ref);
	mdev->mem = file;
	return 0;
}

void mk_vdpa_mem_allow(struct mk_vdpa *mdev, const struct range *ranges,
		       unsigned int nr)
{
	guard(mutex)(&mdev->mem_lock);
	memcpy(mdev->ranges, ranges, nr * sizeof(*ranges));
	mdev->nr_ranges = nr;
}

void mk_vdpa_mem_allow_instance(struct mk_vdpa *mdev)
{
	guard(mutex)(&mdev->mem_lock);
	mdev->nr_ranges = mk_virtio_hdev_memory(mdev->hdev, mdev->ranges,
						MK_VDPA_MAX_RANGES);
}

void mk_vdpa_mem_drop(struct mk_vdpa *mdev, phys_addr_t start, u64 size)
{
	struct range cut = { .start = start, .end = start + size - 1 };
	struct range kept[MK_VDPA_MAX_RANGES];
	unsigned int i, nr = 0;

	guard(mutex)(&mdev->mem_lock);
	for (i = 0; i < mdev->nr_ranges; i++) {
		const struct range *r = &mdev->ranges[i];

		if (!range_overlaps(r, &cut)) {
			kept[nr++] = *r;
			continue;
		}
		if (r->start < cut.start && nr < MK_VDPA_MAX_RANGES)
			kept[nr++] = (struct range){ r->start, cut.start - 1 };
		if (r->end > cut.end && nr < MK_VDPA_MAX_RANGES)
			kept[nr++] = (struct range){ cut.end + 1, r->end };
	}
	memcpy(mdev->ranges, kept, nr * sizeof(*kept));
	mdev->nr_ranges = nr;
}

/* Of what is no longer allowed; @size 0 is everything */
void mk_vdpa_mem_zap(struct mk_vdpa *mdev, phys_addr_t start, u64 size)
{
	unmap_mapping_range(mdev->mem->f_mapping, start, size, 1);
}

/* Tell the device what is allowed now, as an IOTLB of IOVA = physical */
int mk_vdpa_mem_set_map(struct mk_vdpa *mdev)
{
	struct vhost_iotlb *iotlb = vhost_iotlb_alloc(0, 0);
	struct vdpa_map_file *files = kcalloc(MK_VDPA_MAX_RANGES, sizeof(*files),
					      GFP_KERNEL);
	unsigned int i;
	int ret = -ENOMEM;

	if (!iotlb || !files)
		goto out;
	scoped_guard(mutex, &mdev->mem_lock) {
		for (i = 0; i < mdev->nr_ranges; i++) {
			const struct range *r = &mdev->ranges[i];

			files[i].file = mdev->mem;
			files[i].offset = r->start;
			ret = vhost_iotlb_add_range_ctx(iotlb, r->start, r->end, r->start,
							VHOST_MAP_RW, &files[i]);
			if (ret)
				goto out;
		}
	}
	ret = mdev->vdpa->config->set_map(mdev->vdpa, 0, iotlb);
out:
	if (iotlb)
		vhost_iotlb_free(iotlb);
	kfree(files);
	return ret;
}
