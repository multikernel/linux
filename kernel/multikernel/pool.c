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

/* On failure @chunk is still the caller's; on success it is the pool's. */
static int mk_pool_chunk_add(struct mk_chunk *chunk)
{
	int ret = mk_range_open(&chunk->range, chunk->node);

	if (ret)
		return ret;

	guard(mutex)(&mk_resources_lock);
	list_add_tail(&chunk->range.list, &mk_pool.memory);
	return 0;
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
 * mk_pool_mem_grow() - Take a contiguous chunk out of this kernel for the pool
 * @size: chunk size in bytes, page aligned; rounded up to MHP_SUBSECTIONS_ALIGN
 * @node: NUMA node to allocate from, or NUMA_NO_NODE for any node
 * @out_base: optional output for the physical base of the new chunk
 * @moved: set when a chunk joined the pool
 *
 * The chunk is hot-removed until mk_pool_mem_shrink() returns it: spawn
 * kernels execute out of it, and this kernel keeps no mapping of it
 * beyond what mk_chunk_map() brings back.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_pool_mem_grow(size_t size, int node, phys_addr_t *out_base,
		     bool *moved)
{
	struct mk_chunk *chunk;
	int ret;

	*moved = false;

	chunk = mk_chunk_take(size, node, MK_POOL_CHUNK_NAME);
	if (IS_ERR(chunk))
		return PTR_ERR(chunk);

	ret = mk_pool_chunk_add(chunk);
	if (ret) {
		mk_chunk_return(chunk);
		return ret;
	}
	if (out_base)
		*out_base = chunk->range.res.start;
	*moved = true;
	return 0;
}

/**
 * mk_pool_mem_grow_at() - Grow the pool with exactly this range
 * @start: physical base, MHP_SUBSECTIONS_ALIGN aligned
 * @size: bytes, MHP_SUBSECTIONS_ALIGN aligned
 * @node: NUMA node of the range, or NUMA_NO_NODE to look it up
 *
 * What a shrink took out at these endpoints an undo puts back at the
 * same ones: nothing is scanned for, the caller (the journal of a
 * removed chunk) knows where the pool lost the range. A memory of
 * that size somewhere else would strand the ranges its instance
 * journal still names.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_pool_mem_grow_at(phys_addr_t start, size_t size, int node)
{
	phys_addr_t end = start + size - 1;
	struct mk_chunk *chunk;
	int ret;

	if (!size || !IS_ALIGNED(start | size, MHP_SUBSECTIONS_ALIGN))
		return -EINVAL;
	if (node == NUMA_NO_NODE)
		node = memory_add_physaddr_to_nid(start);
	if (node < 0 || node >= MAX_NUMNODES || !node_online(node))
		return -EINVAL;

	if (offline_and_remove_subsections(start, size))
		return -EBUSY;

	chunk = mk_chunk_claim(start, size, node, MK_POOL_CHUNK_NAME);
	if (IS_ERR(chunk)) {
		pr_err("%pa-%pa could not be put in the pool: %ld\n",
		       &start, &end, PTR_ERR(chunk));
		add_and_online_subsections(node, start, size, MMOP_ONLINE_KERNEL,
					   "System RAM");
		return PTR_ERR(chunk);
	}

	ret = mk_pool_chunk_add(chunk);
	if (ret)
		mk_chunk_drop(chunk);
	return ret;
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

	chunk = mk_chunk_claim(start, size, node, MK_POOL_CHUNK_NAME);
	if (IS_ERR(chunk))
		return PTR_ERR(chunk);

	ret = mk_pool_chunk_add(chunk);
	if (ret)
		mk_chunk_drop(chunk);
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
 * @moved: set when a chunk left the pool
 *
 * Return: 0 on success, -ENOENT when no chunk matches @start and @size,
 * -EBUSY when the chunk still has outstanding allocations.
 */
int mk_pool_mem_shrink(phys_addr_t start, size_t size, bool *moved)
{
	struct mk_chunk *chunk;

	*moved = false;

	chunk = mk_pool_chunk_del(start, size);
	if (IS_ERR(chunk))
		return PTR_ERR(chunk);

	mk_chunk_return(chunk);
	*moved = true;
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
		if (chunk->claimed)
			mk_chunk_drop(chunk);
		else
			mk_chunk_return(chunk);
	}
	return ret;
}
