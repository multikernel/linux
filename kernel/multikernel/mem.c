// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel instance memory
 *
 * An instance is given regions of the pool's memory. Each region has an
 * allocator of its own, which the instance's kernel image and its initrd
 * come from.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/ioport.h>
#include <linux/kexec.h>
#include <linux/list.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/genalloc.h>
#include <linux/io.h>
#include <linux/slab.h>
#include <linux/multikernel.h>

#include "internal.h"

struct mk_alloc_bounds {
	unsigned long min, max, align;
};

/* First fit like gen_pool_first_fit_align(), kept inside [min, max] */
static unsigned long mk_range_algo(unsigned long *map, unsigned long size,
				   unsigned long start, unsigned int nr,
				   void *data, struct gen_pool *pool,
				   unsigned long start_addr)
{
	struct mk_alloc_bounds *r = data;
	int order = pool->min_alloc_order;
	unsigned long align_mask = (r->align >> order) - 1;
	unsigned long align_off = (start_addr & (r->align - 1)) >> order;
	unsigned long bit;

	if (r->min > start_addr)
		start = max(start, DIV_ROUND_UP(r->min - start_addr, 1UL << order));
	if (start >= size)
		return size;
	bit = bitmap_find_next_zero_area_off(map, size, start, nr,
					     align_mask, align_off);
	if (bit >= size || start_addr + ((bit + nr) << order) - 1 > r->max)
		return size;
	return bit;
}

/**
 * mk_range_alloc() - Allocate from a range
 * @range: the range, which may have its allocator taken away
 * @size: bytes
 * @align: alignment, a power of 2 of at least PAGE_SIZE
 * @min: Lowest physical address the allocation may start at
 * @max: Highest physical address the allocation may end at
 *
 * Return: physical address of the allocated memory, or 0 on failure.
 */
phys_addr_t mk_range_alloc(struct mk_range *range, size_t size, size_t align,
			   phys_addr_t min, phys_addr_t max)
{
	struct mk_alloc_bounds bounds = { .min = min, .max = max, .align = align };

	lockdep_assert_held(&mk_resources_lock);
	if (!range->alloc || range->res.end < min || range->res.start > max)
		return 0;
	return gen_pool_alloc_algo(range->alloc, size, mk_range_algo, &bounds);
}

/**
 * mk_instance_pool_alloc() - Allocate from an instance's memory
 * @instance: Instance to allocate from
 * @size: Size to allocate
 * @align: Alignment requirement (must be power of 2)
 * @min: Lowest physical address the allocation may start at
 * @max: Highest physical address the allocation may end at
 *
 * Return: physical address of the allocated memory, or 0 on failure.
 */
phys_addr_t mk_instance_pool_alloc(struct mk_instance *instance, size_t size,
				   size_t align, phys_addr_t min,
				   phys_addr_t max)
{
	struct mk_range *region;
	phys_addr_t addr;

	align = roundup_pow_of_two(max_t(size_t, align, PAGE_SIZE));

	guard(mutex)(&mk_resources_lock);
	list_for_each_entry(region, &instance->res.memory, list) {
		addr = mk_range_alloc(region, size, align, min, max);
		if (addr)
			return addr;
	}
	return 0;
}

void mk_instance_pool_free(struct mk_instance *instance, phys_addr_t phys,
			   size_t size)
{
	struct mk_range *region;

	guard(mutex)(&mk_resources_lock);
	region = mk_range_find(&instance->res.memory, phys);
	if (region && region->alloc)
		gen_pool_free(region->alloc, phys, size);
}

static struct mk_range *mk_instance_find_region(struct mk_instance *instance,
						phys_addr_t phys_addr, size_t size)
{
	struct mk_range *region;

	lockdep_assert_held(&mk_resources_lock);
	region = mk_range_find(&instance->res.memory, phys_addr);
	if (region && region->res.start == phys_addr &&
	    resource_size(&region->res) == size)
		return region;
	return NULL;
}

/* Make a region of pool memory the caller took, and still owns on failure */
static int mk_instance_add_region(struct mk_instance *instance,
				  phys_addr_t phys_addr, size_t size, int node)
{
	struct mk_range *region;
	struct resource *parent;
	int ret = -ENOMEM;

	region = kzalloc_obj(*region, GFP_KERNEL);
	if (!region)
		return -ENOMEM;

	/*
	 * User space finds the instance's memory by this name in /proc/iomem,
	 * so the number is never one a removed region had.
	 */
	region->res.name = kasprintf(GFP_KERNEL, "mk-instance-%d-%s-region-%u",
				     instance->id, instance->name,
				     instance->next_region);
	if (!region->res.name)
		goto err_free;

	region->res.start = phys_addr;
	region->res.end = phys_addr + size - 1;
	region->res.flags = IORESOURCE_MEM | IORESOURCE_BUSY;

	parent = mk_pool_chunk_resource(phys_addr);
	ret = parent ? insert_resource(parent, &region->res) : -ENODEV;
	if (ret)
		goto err_free_name;

	ret = mk_range_open(region, node);
	if (ret)
		goto err_remove;

	ret = mk_grant_add(instance, phys_addr, size);
	if (ret)
		goto err_close;

	scoped_guard(mutex, &mk_resources_lock)
		list_add_tail(&region->list, &instance->res.memory);
	instance->next_region++;
	return 0;

err_close:
	mk_range_close(region);
err_remove:
	remove_resource(&region->res);
err_free_name:
	kfree(region->res.name);
err_free:
	kfree(region);
	return ret;
}

/* Nothing is allocated from the region any more */
static void mk_instance_del_region(struct mk_instance *instance,
				   struct mk_range *region)
{
	scoped_guard(mutex, &mk_resources_lock) {
		list_del(&region->list);
		WARN_ON(mk_range_close(region));
	}
	mk_grant_remove(instance, region->res.start, resource_size(&region->res));
	if (region->res.parent)
		remove_resource(&region->res);
	mk_pool_mem_free(region->res.start, resource_size(&region->res));
	kfree(region->res.name);
	kfree(region);
}

/**
 * mk_instance_free_regions() - Hand all of an instance's memory back
 * @instance: Target instance
 *
 * Nothing may be allocated from the instance's memory any more.
 */
void mk_instance_free_regions(struct mk_instance *instance)
{
	struct mk_range *region, *tmp;

	list_for_each_entry_safe(region, tmp, &instance->res.memory, list)
		mk_instance_del_region(instance, region);
}

/**
 * mk_instance_alloc_memory() - Give an instance memory from the pool
 * @instance: Target instance, which has no memory yet
 * @size: Bytes, page aligned
 * @node: NUMA node to allocate from, or NUMA_NO_NODE for any node
 *
 * The memory comes as one region if the pool has it in one piece, and as
 * few as it takes otherwise.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_instance_alloc_memory(struct mk_instance *instance, size_t size, int node)
{
	size_t chunk_size;
	phys_addr_t base;
	int ret;

	while (size) {
		/*
		 * Fragmented pool: halve until a piece fits. Dropping
		 * straight to tiny chunks would splinter the grant into
		 * more regions than the spawn's memory map can carry.
		 */
		chunk_size = size;
		base = mk_pool_mem_alloc(chunk_size, node);
		while (!base && chunk_size > PAGE_SIZE) {
			chunk_size = ALIGN_DOWN(chunk_size / 2, PAGE_SIZE);
			base = mk_pool_mem_alloc(chunk_size, node);
		}
		if (!base) {
			pr_err("pool is short of %zu bytes for instance %d (%s)\n",
			       size, instance->id, instance->name);
			ret = -ENOMEM;
			goto err_free;
		}

		ret = mk_instance_add_region(instance, base, chunk_size, node);
		if (ret) {
			mk_pool_mem_free(base, chunk_size);
			goto err_free;
		}
		size -= chunk_size;
	}
	return 0;

err_free:
	mk_instance_free_regions(instance);
	return ret;
}

/**
 * mk_instance_add_memory_region() - Add a memory region to an instance
 * @instance: Target instance
 * @phys_addr: Physical address of the region, page aligned
 * @size: Size of the region, page aligned
 *
 * Takes the region out of the main multikernel pool and adds it to the
 * instance's list of them. The region is the one the instance's
 * kernel is told to add, so no other instance can be given it.
 *
 * Return: 0 on success, -EBUSY if the region is not free pool memory, or
 * another negative error code.
 */
int mk_instance_add_memory_region(struct mk_instance *instance,
				  phys_addr_t phys_addr, size_t size)
{
	phys_addr_t end = phys_addr + size - 1;
	int node, ret;

	node = mk_pool_mem_alloc_at(phys_addr, size);
	if (node < 0) {
		pr_err("%pa-%pa is not free pool memory for instance %d: %d\n",
		       &phys_addr, &end, instance->id, node);
		return node;
	}

	ret = mk_instance_add_region(instance, phys_addr, size, node);
	if (ret)
		mk_pool_mem_free(phys_addr, size);
	return ret;
}

/**
 * mk_instance_begin_memory_removal() - Stop allocating from a region
 * @instance: Target instance
 * @phys_addr: Physical address of the memory region
 * @size: Size of the memory region
 *
 * Takes the region's allocator away so nothing more is allocated from it.
 * Follow with mk_instance_finish_memory_removal(), or with
 * mk_instance_abort_memory_removal() if the region has to stay.
 *
 * Return: 0 on success, -ENOENT if no region matches exactly, -EBUSY if the
 * instance's kernel image lives in it.
 */
int mk_instance_begin_memory_removal(struct mk_instance *instance,
				     phys_addr_t phys_addr, size_t size)
{
	struct mk_range *region;
	phys_addr_t end = phys_addr + size - 1;
	int ret;

	guard(mutex)(&mk_resources_lock);
	region = mk_instance_find_region(instance, phys_addr, size);
	if (!region) {
		pr_warn("%pa-%pa is not a memory region of instance %d (%s)\n",
			&phys_addr, &end, instance->id, instance->name);
		return -ENOENT;
	}

	ret = mk_range_close(region);
	if (ret) {
		pr_err("%pa-%pa stays with instance %d (%s): its kernel image lives there\n",
		       &phys_addr, &end, instance->id, instance->name);
		return ret;
	}
	ret = mk_grant_close(instance, phys_addr, size);
	if (ret) {
		pr_err("%pa-%pa stays with instance %d (%s): a device's ring lives there\n",
		       &phys_addr, &end, instance->id, instance->name);
		WARN_ON(mk_range_open(region, NUMA_NO_NODE));
	}
	return ret;
}

/**
 * mk_instance_abort_memory_removal() - Allocate from a region again
 * @instance: Target instance
 * @phys_addr: Physical address of the memory region
 * @size: Size of the memory region
 */
void mk_instance_abort_memory_removal(struct mk_instance *instance,
				      phys_addr_t phys_addr, size_t size)
{
	struct mk_range *region;
	phys_addr_t end = phys_addr + size - 1;

	mk_grant_reopen(instance, phys_addr, size);

	guard(mutex)(&mk_resources_lock);
	region = mk_instance_find_region(instance, phys_addr, size);
	/* Still the instance's own and handed back with it, just not allocatable */
	if (region && !region->alloc && mk_range_open(region, NUMA_NO_NODE))
		pr_warn("instance %d (%s) keeps %pa-%pa without allocating from it\n",
			instance->id, instance->name, &phys_addr, &end);
}

/**
 * mk_instance_finish_memory_removal() - Hand a region back to the multikernel pool
 * @instance: Target instance
 * @phys_addr: Physical address of the memory region
 * @size: Size of the memory region
 *
 * The region must have been through mk_instance_begin_memory_removal().
 */
void mk_instance_finish_memory_removal(struct mk_instance *instance,
				       phys_addr_t phys_addr, size_t size)
{
	struct mk_range *region;

	scoped_guard(mutex, &mk_resources_lock)
		region = mk_instance_find_region(instance, phys_addr, size);
	mk_instance_del_region(instance, region);
}

/**
 * mk_instance_remove_memory_region() - Remove a memory region from an instance
 * @instance: Target instance
 * @phys_addr: Physical address of the memory region
 * @size: Size of the memory region
 *
 * For instances not running a kernel, where no hotplug is involved.
 *
 * Return: 0 on success, or an error from mk_instance_begin_memory_removal().
 */
int mk_instance_remove_memory_region(struct mk_instance *instance,
				     phys_addr_t phys_addr, size_t size)
{
	int ret;

	ret = mk_instance_begin_memory_removal(instance, phys_addr, size);
	if (!ret)
		mk_instance_finish_memory_removal(instance, phys_addr, size);
	return ret;
}
