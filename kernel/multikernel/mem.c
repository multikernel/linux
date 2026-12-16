// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel memory management
 *
 * The spawn kernel memory pool is a list of physically contiguous chunks
 * the kernel takes out of itself at runtime. Each chunk has an allocator of
 * its own, and so has each region of it an instance is given.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/ioport.h>
#include <linux/kexec.h>
#include <linux/list.h>
#include <linux/memory_hotplug.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/mutex.h>
#include <linux/genalloc.h>
#include <linux/io.h>
#include <linux/nodemask.h>
#include <linux/slab.h>
#include <linux/multikernel.h>

#include "internal.h"

#define MK_POOL_CHUNK_NAME	"Multikernel Memory Pool"

/* The pool's memory: empty until a baseline or an overlay grows it */
static struct {
	struct list_head chunks;	/* struct mk_chunk */
	struct mutex lock;		/* chunks and their allocators */
} mk_mem = {
	.chunks = LIST_HEAD_INIT(mk_mem.chunks),
	.lock = __MUTEX_INITIALIZER(mk_mem.lock),
};

/* A page allocator over one physically contiguous range */
static struct gen_pool *mk_range_pool_create(phys_addr_t start, size_t size,
					     int node)
{
	struct gen_pool *pool = gen_pool_create(PAGE_SHIFT, node);

	if (pool && gen_pool_add(pool, start, size, node)) {
		gen_pool_destroy(pool);
		return NULL;
	}
	return pool;
}

static bool mk_range_pool_unused(struct gen_pool *pool)
{
	return gen_pool_avail(pool) == gen_pool_size(pool);
}

static struct mk_chunk *mk_pool_chunk_find(phys_addr_t addr)
{
	struct mk_chunk *chunk;

	lockdep_assert_held(&mk_mem.lock);
	list_for_each_entry(chunk, &mk_mem.chunks, list)
		if (addr >= chunk->res.start && addr <= chunk->res.end)
			return chunk;
	return NULL;
}

/**
 * mk_pool_mem_alloc() - Allocate memory from the multikernel pool
 * @size: size to allocate
 * @node: NUMA node to allocate from, or NUMA_NO_NODE for any node
 *
 * Return: physical address of the allocated memory, or 0 on failure.
 */
phys_addr_t mk_pool_mem_alloc(size_t size, int node)
{
	struct mk_chunk *chunk;
	unsigned long addr;

	if (node != NUMA_NO_NODE && (node < 0 || node >= MAX_NUMNODES))
		return 0;

	guard(mutex)(&mk_mem.lock);
	list_for_each_entry(chunk, &mk_mem.chunks, list) {
		if (node != NUMA_NO_NODE && chunk->node != node)
			continue;
		addr = gen_pool_alloc(chunk->pool, size);
		if (addr)
			return addr;
	}
	return 0;
}

static unsigned long mk_pool_algo_at(unsigned long *map, unsigned long size,
				     unsigned long start, unsigned int nr,
				     void *data, struct gen_pool *pool,
				     unsigned long start_addr)
{
	unsigned long addr = *(unsigned long *)data;
	unsigned long bit;

	if (addr < start_addr)
		return size;
	bit = (addr - start_addr) >> pool->min_alloc_order;
	if (bit >= size || bitmap_find_next_zero_area(map, size, bit, nr, 0) != bit)
		return size;
	return bit;
}

static int mk_pool_mem_alloc_at(phys_addr_t addr, size_t size)
{
	unsigned long start = addr;
	struct mk_chunk *chunk;

	if (!size || !PAGE_ALIGNED(addr) || !PAGE_ALIGNED(size))
		return -EINVAL;

	guard(mutex)(&mk_mem.lock);
	chunk = mk_pool_chunk_find(addr);
	if (!chunk || gen_pool_alloc_algo(chunk->pool, size, mk_pool_algo_at,
					  &start) != start)
		return -EBUSY;
	return chunk->node;
}

/**
 * mk_pool_mem_free() - Free memory back to the multikernel pool
 * @addr: physical address to free
 * @size: size to free
 */
void mk_pool_mem_free(phys_addr_t addr, size_t size)
{
	struct mk_chunk *chunk;

	if (!addr)
		return;

	guard(mutex)(&mk_mem.lock);
	chunk = mk_pool_chunk_find(addr);
	if (chunk && gen_pool_has_addr(chunk->pool, addr, size))
		gen_pool_free(chunk->pool, addr, size);
}

/**
 * mk_pool_chunk_resource() - Find the pool chunk resource holding an address
 * @addr: physical address inside the pool
 *
 * The chunk cannot go away while it still has child allocations, so the
 * caller holds no reference.
 *
 * Return: the chunk resource, usable as an insert_resource() parent, or
 * NULL when @addr is outside the pool.
 */
struct resource *mk_pool_chunk_resource(phys_addr_t addr)
{
	struct mk_chunk *chunk;

	guard(mutex)(&mk_mem.lock);
	chunk = mk_pool_chunk_find(addr);
	return chunk ? &chunk->res : NULL;
}

/**
 * mk_pool_for_each_chunk() - Run a callback over every pool chunk
 * @fn: callback, stops the walk when it returns non-zero
 * @data: opaque argument passed to @fn
 *
 * @fn runs under the pool mutex, so it must not allocate from the pool.
 *
 * Return: 0 or the first non-zero callback return value.
 */
int mk_pool_for_each_chunk(int (*fn)(struct mk_chunk *, void *), void *data)
{
	struct mk_chunk *chunk;
	int ret;

	guard(mutex)(&mk_mem.lock);
	list_for_each_entry(chunk, &mk_mem.chunks, list) {
		ret = fn(chunk, data);
		if (ret)
			return ret;
	}
	return 0;
}

struct mk_pool_range {
	unsigned long min, max, align;
};

/* First fit like gen_pool_first_fit_align(), kept inside [min, max] */
static unsigned long mk_pool_algo_range(unsigned long *map, unsigned long size,
					unsigned long start, unsigned int nr,
					void *data, struct gen_pool *pool,
					unsigned long start_addr)
{
	struct mk_pool_range *r = data;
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
	struct mk_pool_range r = { .min = min, .max = max };
	struct mk_memory_region *region;
	unsigned long addr;

	r.align = roundup_pow_of_two(max_t(size_t, align, PAGE_SIZE));

	guard(mutex)(&instance->pool_lock);
	list_for_each_entry(region, &instance->memory_regions, list) {
		if (!region->pool || region->res.end < min ||
		    region->res.start > max)
			continue;
		addr = gen_pool_alloc_algo(region->pool, size,
					   mk_pool_algo_range, &r);
		if (addr)
			return addr;
	}
	return 0;
}

void mk_instance_pool_free(struct mk_instance *instance, phys_addr_t phys,
			   size_t size)
{
	struct mk_memory_region *region;

	guard(mutex)(&instance->pool_lock);
	list_for_each_entry(region, &instance->memory_regions, list) {
		if (region->pool && gen_pool_has_addr(region->pool, phys, size)) {
			gen_pool_free(region->pool, phys, size);
			return;
		}
	}
}

static struct mk_memory_region *mk_instance_find_region(struct mk_instance *instance,
							phys_addr_t phys_addr, size_t size)
{
	struct mk_memory_region *region;

	list_for_each_entry(region, &instance->memory_regions, list)
		if (region->res.start == phys_addr &&
		    resource_size(&region->res) == size)
			return region;
	return NULL;
}

/* Make a region of pool memory the caller took, and still owns on failure */
static int mk_instance_add_region(struct mk_instance *instance,
				  phys_addr_t phys_addr, size_t size, int node)
{
	struct mk_memory_region *region;
	struct resource *parent;
	int ret = -ENOMEM;

	region = kzalloc_obj(*region, GFP_KERNEL);
	if (!region)
		return -ENOMEM;

	/* User space finds the instance's memory by this name in /proc/iomem */
	region->res.name = kasprintf(GFP_KERNEL, "mk-instance-%d-%s-region-%d",
				     instance->id, instance->name,
				     instance->region_count);
	if (!region->res.name)
		goto err_free;

	region->res.start = phys_addr;
	region->res.end = phys_addr + size - 1;
	region->res.flags = IORESOURCE_MEM | IORESOURCE_BUSY;

	parent = mk_pool_chunk_resource(phys_addr);
	ret = parent ? insert_resource(parent, &region->res) : -ENODEV;
	if (ret)
		goto err_free_name;

	region->pool = mk_range_pool_create(phys_addr, size, node);
	if (!region->pool) {
		ret = -ENOMEM;
		goto err_remove;
	}

	scoped_guard(mutex, &instance->pool_lock)
		list_add_tail(&region->list, &instance->memory_regions);
	instance->region_count++;
	return 0;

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
				   struct mk_memory_region *region)
{
	scoped_guard(mutex, &instance->pool_lock)
		list_del(&region->list);
	if (region->pool)
		gen_pool_destroy(region->pool);
	if (region->res.parent)
		remove_resource(&region->res);
	mk_pool_mem_free(region->res.start, resource_size(&region->res));
	kfree(region->res.name);
	kfree(region);
	instance->region_count--;
}

/**
 * mk_instance_free_regions() - Hand all of an instance's memory back
 * @instance: Target instance
 *
 * Nothing may be allocated from the instance's memory any more.
 */
void mk_instance_free_regions(struct mk_instance *instance)
{
	struct mk_memory_region *region, *tmp;

	list_for_each_entry_safe(region, tmp, &instance->memory_regions, list)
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
 * instance's memory_regions list. The region is the one the instance's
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
 * instance's kernel image or control block lives in it.
 */
int mk_instance_begin_memory_removal(struct mk_instance *instance,
				     phys_addr_t phys_addr, size_t size)
{
	struct mk_memory_region *region;
	phys_addr_t end = phys_addr + size - 1;

	region = mk_instance_find_region(instance, phys_addr, size);
	if (!region) {
		pr_warn("%pa-%pa is not a memory region of instance %d (%s)\n",
			&phys_addr, &end, instance->id, instance->name);
		return -ENOENT;
	}

	guard(mutex)(&instance->pool_lock);
	if (!region->pool)
		return 0;
	if (!mk_range_pool_unused(region->pool)) {
		pr_err("%pa-%pa stays with instance %d (%s): its kernel image or control block lives there\n",
		       &phys_addr, &end, instance->id, instance->name);
		return -EBUSY;
	}
	gen_pool_destroy(region->pool);
	region->pool = NULL;
	return 0;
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
	struct mk_memory_region *region;
	phys_addr_t end = phys_addr + size - 1;

	region = mk_instance_find_region(instance, phys_addr, size);
	if (!region)
		return;

	guard(mutex)(&instance->pool_lock);
	if (region->pool)
		return;
	/* Still the instance's own and handed back with it, just not allocatable */
	region->pool = mk_range_pool_create(phys_addr, size, NUMA_NO_NODE);
	if (!region->pool)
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
	mk_instance_del_region(instance,
			       mk_instance_find_region(instance, phys_addr, size));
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

/*
 * Pool chunks are hot-removed from this kernel: their pages, struct
 * pages and direct mapping all go, so no stray pointer here can reach
 * memory another kernel runs on. Zones are tried in the page allocator's
 * fallback order, which leaves the low zones that devices with narrow DMA
 * masks depend on for last, and each is scanned from the top down (higher
 * addresses are less likely to hold pinned kernel allocations).
 */
static int mk_take_from_zone(struct zone *zone, u64 size, phys_addr_t *start)
{
	const unsigned long step = PHYS_PFN(MHP_SUBSECTIONS_ALIGN);
	unsigned long nr_pages = PHYS_PFN(size);
	unsigned long first = ALIGN(zone->zone_start_pfn, step);
	unsigned long candidate;

	if (!populated_zone(zone) || zone_end_pfn(zone) < first + nr_pages)
		return -ENOMEM;

	candidate = ALIGN_DOWN(zone_end_pfn(zone) - nr_pages, step);
	for (;;) {
		if (!offline_and_remove_subsections(PFN_PHYS(candidate), size)) {
			*start = PFN_PHYS(candidate);
			return 0;
		}
		if (candidate < first + step)
			return -ENOMEM;
		candidate -= step;
		cond_resched();
	}
}

static int mk_take_memory(u64 size, int node, phys_addr_t *start, int *nid,
			  bool *movable)
{
	struct zonelist *zonelist;
	struct zoneref *z;
	struct zone *zone;

	if (node == NUMA_NO_NODE)
		zonelist = node_zonelist(numa_mem_id(), GFP_KERNEL);
	else
		zonelist = node_zonelist(node, __GFP_THISNODE);

	for_each_zone_zonelist(zone, z, zonelist, ZONE_MOVABLE) {
		if (mk_take_from_zone(zone, size, start))
			continue;
		*nid = zone_to_nid(zone);
		*movable = zone_idx(zone) == ZONE_MOVABLE;
		return 0;
	}
	return -ENOMEM;
}

static DEFINE_MUTEX(mk_chunk_map_lock);

/**
 * mk_chunk_map() - Map part of a chunk back at its direct-map address
 * @start: physical base, page aligned
 * @size: bytes, page aligned
 *
 * A chunk is hot-removed from this kernel, be it one of the pool or the
 * one an architecture parks CPUs in. What this kernel keeps there for
 * itself, the park area and each instance's control block, it reads,
 * writes and executes through __va(), so exactly those pages come back.
 * The lock keeps two mappers from populating the same page table page,
 * and holding the online memory stable keeps memory hotplug out of it.
 */
int mk_chunk_map(phys_addr_t start, size_t size)
{
	int ret;

	guard(mutex)(&mk_chunk_map_lock);
	get_online_mems();
	ret = mk_arch_chunk_map(start, size);
	put_online_mems();
	return ret;
}

void mk_chunk_unmap(phys_addr_t start, size_t size)
{
	guard(mutex)(&mk_chunk_map_lock);
	get_online_mems();
	mk_arch_chunk_unmap(start, size);
	put_online_mems();
}

/**
 * mk_pool_mem_zalloc() - Zeroed pool memory for what this kernel shares with a spawn
 * @size: bytes, rounded up to whole pages
 *
 * What a spawn keeps using once this kernel is gone must not lie in this
 * kernel's RAM: the spawn takes that over in whole granules, and would
 * lose one around every such page for good. Reached through __va().
 *
 * Return: the physical address, or 0 on failure.
 */
phys_addr_t mk_pool_mem_zalloc(size_t size)
{
	phys_addr_t phys;

	size = PAGE_ALIGN(size);
	phys = mk_pool_mem_alloc(size, NUMA_NO_NODE);
	if (!phys)
		return 0;
	if (mk_chunk_map(phys, size)) {
		mk_pool_mem_free(phys, size);
		return 0;
	}
	memset(phys_to_virt(phys), 0, size);
	return phys;
}

void mk_pool_mem_zfree(phys_addr_t phys, size_t size)
{
	size = PAGE_ALIGN(size);
	mk_chunk_unmap(phys, size);
	mk_pool_mem_free(phys, size);
}

static void mk_chunk_init(struct mk_chunk *chunk, const char *name,
			       phys_addr_t start, size_t size, int node)
{
	chunk->node = node;
	chunk->res.name = name;
	chunk->res.start = start;
	chunk->res.end = start + size - 1;
	chunk->res.flags = IORESOURCE_BUSY | IORESOURCE_MEM;
	chunk->res.desc = IORES_DESC_RESERVED;
}

/* On failure @chunk is still the caller's; on success it is the pool's. */
static int mk_pool_chunk_add(struct mk_chunk *chunk)
{
	chunk->pool = mk_range_pool_create(chunk->res.start,
					   resource_size(&chunk->res),
					   chunk->node);
	if (!chunk->pool)
		return -ENOMEM;

	guard(mutex)(&mk_mem.lock);
	list_add_tail(&chunk->list, &mk_mem.chunks);
	return 0;
}

/* Out of the pool, unless something is allocated from it */
static int mk_pool_chunk_unlink(struct mk_chunk *chunk)
{
	lockdep_assert_held(&mk_mem.lock);
	if (!mk_range_pool_unused(chunk->pool))
		return -EBUSY;

	gen_pool_destroy(chunk->pool);
	chunk->pool = NULL;
	list_del(&chunk->list);
	return 0;
}

/**
 * mk_chunk_take() - Take a contiguous chunk of memory out of this kernel
 * @size: bytes, page aligned; rounded up to MHP_SUBSECTIONS_ALIGN
 * @node: NUMA node to take it from, or NUMA_NO_NODE for any node
 * @name: what /proc/iomem calls it
 *
 * The chunk is hot-removed, so that no stray pointer of this kernel reaches
 * memory another kernel runs on, until mk_chunk_return() adds it again.
 * It is the caller's: only mk_pool_mem_grow() puts one into the pool.
 *
 * Return: the chunk, or an ERR_PTR().
 */
struct mk_chunk *mk_chunk_take(size_t size, int node, const char *name)
{
	struct mk_chunk *chunk;
	phys_addr_t start;
	int nid, ret;

	if (!size || !PAGE_ALIGNED(size))
		return ERR_PTR(-EINVAL);
	if (node != NUMA_NO_NODE && (node < 0 || node >= MAX_NUMNODES ||
				     !node_online(node)))
		return ERR_PTR(-EINVAL);

	chunk = kzalloc_obj(*chunk, GFP_KERNEL);
	if (!chunk)
		return ERR_PTR(-ENOMEM);

	size = ALIGN(size, MHP_SUBSECTIONS_ALIGN);
	ret = mk_take_memory(size, node, &start, &nid, &chunk->movable);
	if (ret) {
		kfree(chunk);
		return ERR_PTR(ret);
	}

	mk_chunk_init(chunk, name, start, size, nid);
	if (insert_resource(&iomem_resource, &chunk->res))
		pr_warn("chunk %pa not registered in /proc/iomem\n",
			&chunk->res.start);
	return chunk;
}

/**
 * mk_chunk_return() - Give a chunk back to this kernel
 * @chunk: what mk_chunk_take() returned, freed here
 */
void mk_chunk_return(struct mk_chunk *chunk)
{
	int online_type = chunk->movable ? MMOP_ONLINE_MOVABLE : MMOP_ONLINE_KERNEL;
	int ret;

	if (chunk->res.parent)
		remove_resource(&chunk->res);

	ret = add_and_online_subsections(chunk->node, chunk->res.start,
					 resource_size(&chunk->res),
					 online_type, "System RAM");
	if (ret)
		pr_err("%pa-%pa could not be given back to the kernel: %d\n",
		       &chunk->res.start, &chunk->res.end, ret);
	kfree(chunk);
}

/**
 * mk_pool_mem_grow() - Take a contiguous chunk out of this kernel for the pool
 * @size: chunk size in bytes, page aligned; rounded up to MHP_SUBSECTIONS_ALIGN
 * @node: NUMA node to allocate from, or NUMA_NO_NODE for any node
 * @out_base: optional output for the physical base of the new chunk
 *
 * The chunk is hot-removed until mk_pool_mem_shrink() returns it: spawn
 * kernels execute out of it, and this kernel keeps no mapping of it
 * beyond what mk_chunk_map() brings back.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_pool_mem_grow(size_t size, int node, phys_addr_t *out_base)
{
	struct mk_chunk *chunk;
	int ret;

	chunk = mk_chunk_take(size, node, MK_POOL_CHUNK_NAME);
	if (IS_ERR(chunk))
		return PTR_ERR(chunk);

	ret = mk_pool_chunk_add(chunk);
	if (ret) {
		mk_chunk_return(chunk);
		return ret;
	}
	if (out_base)
		*out_base = chunk->res.start;
	return 0;
}

/**
 * mk_pool_mem_claim() - Put memory no kernel runs on into the pool
 * @start: physical base, MHP_SUBSECTIONS_ALIGN aligned
 * @size: bytes, MHP_SUBSECTIONS_ALIGN aligned
 * @node: NUMA node of the range, or NUMA_NO_NODE to look it up
 *
 * For RAM of a fenced predecessor that this kernel took over but never
 * added: it is out of every zone already, as a grown chunk is, and a
 * shrink adds it to this kernel like any other chunk. The caller vouches
 * that the range is RAM; anything this kernel knows at that address,
 * RAM, a device window or another chunk, makes the claim fail.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_pool_mem_claim(phys_addr_t start, size_t size, int node)
{
	struct mk_chunk *chunk;
	int ret;

	if (!size || !IS_ALIGNED(start | size, MHP_SUBSECTIONS_ALIGN))
		return -EINVAL;
	if (node == NUMA_NO_NODE)
		node = memory_add_physaddr_to_nid(start);
	if (node < 0 || node >= MAX_NUMNODES || !node_online(node))
		return -EINVAL;

	chunk = kzalloc_obj(*chunk, GFP_KERNEL);
	if (!chunk)
		return -ENOMEM;
	mk_chunk_init(chunk, MK_POOL_CHUNK_NAME, start, size, node);
	chunk->claimed = true;
	ret = request_resource(&iomem_resource, &chunk->res) ? -EBUSY : 0;
	if (!ret) {
		ret = mk_pool_chunk_add(chunk);
		if (ret)
			release_resource(&chunk->res);
	}
	if (ret)
		kfree(chunk);
	return ret;
}

/* Out of the pool, if it is a whole chunk with nothing allocated from it */
static struct mk_chunk *mk_pool_chunk_del(phys_addr_t start, size_t size)
{
	struct mk_chunk *chunk;
	int ret;

	guard(mutex)(&mk_mem.lock);
	chunk = mk_pool_chunk_find(start);
	if (!chunk || chunk->res.start != start ||
	    resource_size(&chunk->res) != size)
		return ERR_PTR(-ENOENT);

	ret = mk_pool_chunk_unlink(chunk);
	return ret ? ERR_PTR(ret) : chunk;
}

/**
 * mk_pool_mem_shrink() - Remove a pool chunk and return it to the kernel
 * @start: physical base of the chunk, exactly as reported by the grow
 * @size: chunk size in bytes
 *
 * Return: 0 on success, -ENOENT when no chunk matches @start and @size,
 * -EBUSY when the chunk still has outstanding allocations.
 */
int mk_pool_mem_shrink(phys_addr_t start, size_t size)
{
	struct mk_chunk *chunk;

	chunk = mk_pool_chunk_del(start, size);
	if (IS_ERR(chunk))
		return PTR_ERR(chunk);

	mk_chunk_return(chunk);
	return 0;
}

/**
 * mk_pool_mem_undo() - Take every chunk out of the pool the way it came
 *
 * For a baseline that failed. A grown chunk goes back to this kernel. A
 * claimed one was never this kernel's, so it is only let go, and can be
 * claimed again.
 *
 * Return: 0 when the pool is empty, -EBUSY when a chunk holds an
 * allocation and stays.
 */
int mk_pool_mem_undo(void)
{
	struct mk_chunk *chunk, *tmp;
	LIST_HEAD(gone);
	int ret = 0;

	scoped_guard(mutex, &mk_mem.lock) {
		list_for_each_entry_safe(chunk, tmp, &mk_mem.chunks, list) {
			if (mk_pool_chunk_unlink(chunk))
				ret = -EBUSY;
			else
				list_add(&chunk->list, &gone);
		}
	}

	list_for_each_entry_safe(chunk, tmp, &gone, list) {
		list_del(&chunk->list);
		if (chunk->claimed) {
			release_resource(&chunk->res);
			kfree(chunk);
		} else {
			mk_chunk_return(chunk);
		}
	}
	return ret;
}
