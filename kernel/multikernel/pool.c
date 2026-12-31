// SPDX-License-Identifier: GPL-2.0-only
/*
 * The pool this kernel manages: what it owns but does not use itself,
 * free to assign to its instances.
 *
 * Managing a pool is a role, not an identity: any kernel given a baseline
 * becomes a parent, which is what allows spawn kernels to spawn in turn.
 *
 * The pool's memory is a list of chunks taken out of this kernel, each
 * with an allocator of its own.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/cleanup.h>
#include <linux/genalloc.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include <linux/memory_hotplug.h>
#include <linux/mm.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/slab.h>

#include "internal.h"

#define MK_POOL_CHUNK_NAME	"Multikernel Memory Pool"

/* Free to assign: its CPUs are parked, and its memory is a list of chunks */
struct mk_resources mk_pool = MK_RESOURCES_INIT(mk_pool);

/*
 * A kernel whose pool holds something manages a pool, and one whose pool
 * is empty does not: there is no other record of the role. An empty pool
 * takes a baseline, and only a baseline.
 */
bool mk_pool_empty(void)
{
	guard(mutex)(&mk_resources_lock);
	return mk_cpu_set_empty(&mk_pool.cpus) &&
	       list_empty(&mk_pool.pci_devices) &&
	       list_empty(&mk_pool.memory);
}

static struct mk_chunk *mk_pool_chunk_find(phys_addr_t addr)
{
	struct mk_range *range;

	lockdep_assert_held(&mk_resources_lock);
	range = mk_range_find(&mk_pool.memory, addr);
	return range ? container_of(range, struct mk_chunk, range) : NULL;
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

	guard(mutex)(&mk_resources_lock);
	list_for_each_entry(chunk, &mk_pool.memory, range.list) {
		if (node != NUMA_NO_NODE && chunk->node != node)
			continue;
		addr = gen_pool_alloc(chunk->range.alloc, size);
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

int mk_pool_mem_alloc_at(phys_addr_t addr, size_t size)
{
	unsigned long start = addr;
	struct mk_chunk *chunk;

	if (!size || !PAGE_ALIGNED(addr) || !PAGE_ALIGNED(size))
		return -EINVAL;

	guard(mutex)(&mk_resources_lock);
	chunk = mk_pool_chunk_find(addr);
	if (!chunk || gen_pool_alloc_algo(chunk->range.alloc, size, mk_pool_algo_at,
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

	guard(mutex)(&mk_resources_lock);
	chunk = mk_pool_chunk_find(addr);
	if (chunk && gen_pool_has_addr(chunk->range.alloc, addr, size))
		gen_pool_free(chunk->range.alloc, addr, size);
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

	guard(mutex)(&mk_resources_lock);
	chunk = mk_pool_chunk_find(addr);
	return chunk ? &chunk->range.res : NULL;
}

/**
 * mk_pool_walk_chunks() - Run a callback over every pool chunk
 * @fn: callback, stops the walk when it returns non-zero
 * @data: opaque argument passed to @fn
 *
 * @fn runs under mk_resources_lock, so it must not allocate from the pool.
 *
 * Return: 0 or the first non-zero callback return value.
 */
int mk_pool_walk_chunks(int (*fn)(struct mk_chunk *, void *), void *data)
{
	struct mk_chunk *chunk;
	int ret;

	guard(mutex)(&mk_resources_lock);
	list_for_each_entry(chunk, &mk_pool.memory, range.list) {
		ret = fn(chunk, data);
		if (ret)
			return ret;
	}
	return 0;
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

/*
 * On failure @chunk is still the caller's; on success it is the pool's.
 * Chunks are kept largest first, so that an allocation that does not name
 * its address leaves alone a small one that was claimed for where it is.
 */
static int mk_pool_chunk_add(struct mk_chunk *chunk)
{
	struct mk_chunk *pos;
	int ret = mk_range_open(&chunk->range, chunk->node);

	if (ret)
		return ret;

	guard(mutex)(&mk_resources_lock);
	list_for_each_entry(pos, &mk_pool.memory, range.list) {
		if (resource_size(&pos->range.res) < resource_size(&chunk->range.res))
			break;
	}
	list_add_tail(&chunk->range.list, &pos->range.list);
	return 0;
}

/*
 * As if the chunk had never been taken: claimed memory was never this
 * kernel's, so it is only let go, and can be claimed again.
 */
static void mk_pool_chunk_undo(struct mk_chunk *chunk)
{
	if (chunk->claimed)
		mk_chunk_drop(chunk);
	else
		mk_chunk_return(chunk);
}

/* Out of the pool, unless something is allocated from it */
static int mk_pool_chunk_unlink(struct mk_chunk *chunk)
{
	int ret;

	lockdep_assert_held(&mk_resources_lock);
	ret = mk_range_close(&chunk->range);
	if (!ret)
		list_del(&chunk->range.list);
	return ret;
}

/**
 * mk_pool_mem_grow() - Take a contiguous chunk for the pool
 * @start: physical base, or MK_ANYWHERE; see mk_chunk_take()
 * @size: chunk size in bytes
 * @node: NUMA node to allocate from, or NUMA_NO_NODE for any node
 *
 * The chunk is hot-removed until mk_pool_mem_shrink() returns it: spawn
 * kernels execute out of it, and this kernel keeps no mapping of it
 * beyond what mk_chunk_map() brings back.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_pool_mem_grow(phys_addr_t start, size_t size, int node)
{
	struct mk_chunk *chunk;
	int ret;

	chunk = mk_chunk_take(start, size, node, MK_POOL_CHUNK_NAME);
	if (IS_ERR(chunk))
		return PTR_ERR(chunk);

	ret = mk_pool_chunk_add(chunk);
	if (ret)
		mk_pool_chunk_undo(chunk);
	return ret;
}

/* Out of the pool, if it is a whole chunk with nothing allocated from it */
static struct mk_chunk *mk_pool_chunk_del(phys_addr_t start, size_t size)
{
	struct mk_chunk *chunk;
	int ret;

	guard(mutex)(&mk_resources_lock);
	chunk = mk_pool_chunk_find(start);
	if (!chunk || chunk->range.res.start != start ||
	    resource_size(&chunk->range.res) != size)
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
 * For a baseline that failed.
 *
 * Return: 0 when the pool is empty, -EBUSY when a chunk holds an
 * allocation and stays.
 */
int mk_pool_mem_undo(void)
{
	struct mk_chunk *chunk, *tmp;
	LIST_HEAD(gone);
	int ret = 0;

	scoped_guard(mutex, &mk_resources_lock) {
		list_for_each_entry_safe(chunk, tmp, &mk_pool.memory, range.list) {
			if (mk_pool_chunk_unlink(chunk))
				ret = -EBUSY;
			else
				list_add(&chunk->range.list, &gone);
		}
	}

	list_for_each_entry_safe(chunk, tmp, &gone, range.list) {
		list_del(&chunk->range.list);
		mk_pool_chunk_undo(chunk);
	}
	return ret;
}
