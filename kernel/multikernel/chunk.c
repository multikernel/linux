// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel chunks: physically contiguous memory outside this kernel
 *
 * A chunk is hot-removed from this kernel: its pages, struct pages and
 * direct mapping all go, so no stray pointer here can reach memory another
 * kernel runs on. Most chunks make up the memory pool, but an architecture
 * may keep one for itself.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/ioport.h>
#include <linux/memory_hotplug.h>
#include <linux/mm.h>
#include <linux/mmzone.h>
#include <linux/mutex.h>
#include <linux/nodemask.h>
#include <linux/slab.h>
#include <linux/multikernel.h>

#include "internal.h"

/*
 * Zones are tried in the page allocator's fallback order, which leaves the
 * low zones that devices with narrow DMA masks depend on for last, and
 * each is scanned from the top down (higher addresses are less likely to
 * hold pinned kernel allocations).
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

static void mk_chunk_init(struct mk_chunk *chunk, const char *name,
			       phys_addr_t start, size_t size, int node)
{
	struct resource *res = &chunk->range.res;

	chunk->node = node;
	res->name = name;
	res->start = start;
	res->end = start + size - 1;
	res->flags = IORESOURCE_BUSY | IORESOURCE_MEM;
	res->desc = IORES_DESC_RESERVED;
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
	if (insert_resource(&iomem_resource, &chunk->range.res))
		pr_warn("chunk %pa not registered in /proc/iomem\n",
			&chunk->range.res.start);
	return chunk;
}

/**
 * mk_chunk_return() - Give a chunk back to this kernel
 * @chunk: what mk_chunk_take() returned, freed here
 */
void mk_chunk_return(struct mk_chunk *chunk)
{
	int online_type = chunk->movable ? MMOP_ONLINE_MOVABLE : MMOP_ONLINE_KERNEL;
	struct resource *res = &chunk->range.res;
	int ret;

	if (res->parent)
		remove_resource(res);

	ret = add_and_online_subsections(chunk->node, res->start,
					 resource_size(res), online_type,
					 "System RAM");
	if (ret)
		pr_err("%pa-%pa could not be given back to the kernel: %d\n",
		       &res->start, &res->end, ret);
	kfree(chunk);
}

/**
 * mk_chunk_claim() - Make a chunk of memory no kernel runs on
 * @start: physical base
 * @size: bytes
 * @node: NUMA node of the range
 * @name: what /proc/iomem calls it
 *
 * The range is out of every zone already. Anything this kernel knows at
 * that address, RAM, a device window or another chunk, makes the claim
 * fail. End with mk_chunk_drop(), or with mk_chunk_return() to add the
 * memory to this kernel.
 *
 * Return: the chunk, or an ERR_PTR().
 */
struct mk_chunk *mk_chunk_claim(phys_addr_t start, size_t size, int node,
				const char *name)
{
	struct mk_chunk *chunk;

	chunk = kzalloc_obj(*chunk, GFP_KERNEL);
	if (!chunk)
		return ERR_PTR(-ENOMEM);

	mk_chunk_init(chunk, name, start, size, node);
	chunk->claimed = true;
	if (request_resource(&iomem_resource, &chunk->range.res)) {
		kfree(chunk);
		return ERR_PTR(-EBUSY);
	}
	return chunk;
}

/**
 * mk_chunk_drop() - Let go of a claimed chunk without taking its memory
 * @chunk: what mk_chunk_claim() returned, freed here
 */
void mk_chunk_drop(struct mk_chunk *chunk)
{
	release_resource(&chunk->range.res);
	kfree(chunk);
}

static DEFINE_MUTEX(mk_chunk_map_lock);

/**
 * mk_chunk_map() - Map part of a chunk back at its direct-map address
 * @start: physical base, page aligned
 * @size: bytes, page aligned
 *
 * A chunk is hot-removed from this kernel, be it one of the pool or the
 * one an architecture parks CPUs in. What this kernel keeps there for
 * itself, the park area and what it shares with each instance, it reads,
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
