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

/* Take [start, start + size), and note where in this kernel it goes back to */
static int mk_take_range(struct mk_chunk *chunk, phys_addr_t start, size_t size)
{
	struct page *page = pfn_to_online_page(PHYS_PFN(start));

	if (!page)
		return -EINVAL;
	chunk->range.res.start = start;
	chunk->node = page_to_nid(page);
	chunk->zone = page_zone(page);
	return offline_and_remove_subsections(start, size);
}

/*
 * Zones are tried in the page allocator's fallback order, which leaves the
 * low zones that devices with narrow DMA masks depend on for last, and
 * each is scanned from the top down (higher addresses are less likely to
 * hold pinned kernel allocations).
 */
static int mk_take_from_zone(struct mk_chunk *chunk, struct zone *zone, size_t size)
{
	const unsigned long step = PHYS_PFN(MHP_SUBSECTIONS_ALIGN);
	unsigned long nr_pages = PHYS_PFN(size);
	unsigned long first = ALIGN(zone->zone_start_pfn, step);
	unsigned long candidate;

	if (!populated_zone(zone) || zone_end_pfn(zone) < first + nr_pages)
		return -ENOMEM;

	candidate = ALIGN_DOWN(zone_end_pfn(zone) - nr_pages, step);
	for (;;) {
		if (!mk_take_range(chunk, PFN_PHYS(candidate), size))
			return 0;
		if (candidate < first + step)
			return -ENOMEM;
		candidate -= step;
		cond_resched();
	}
}

static int mk_take_anywhere(struct mk_chunk *chunk, size_t size, int node)
{
	struct zonelist *zonelist;
	struct zoneref *z;
	struct zone *zone;

	if (node == NUMA_NO_NODE)
		zonelist = node_zonelist(numa_mem_id(), GFP_KERNEL);
	else
		zonelist = node_zonelist(node, __GFP_THISNODE);

	for_each_zone_zonelist(zone, z, zonelist, ZONE_MOVABLE) {
		if (!mk_take_from_zone(chunk, zone, size))
			return 0;
	}
	return -ENOMEM;
}

/*
 * RAM no kernel runs on is out of every zone already. Anything this kernel
 * knows at that address, a device window or another chunk, is in the way.
 */
static int mk_claim_range(struct mk_chunk *chunk, phys_addr_t start, int node)
{
	if (node == NUMA_NO_NODE)
		node = memory_add_physaddr_to_nid(start);
	if (!node_online(node))
		return -EINVAL;
	chunk->range.res.start = start;
	chunk->node = node;
	chunk->claimed = true;
	return 0;
}

/**
 * mk_chunk_take() - Take a contiguous chunk of memory
 * @start: physical base, MHP_SUBSECTIONS_ALIGN aligned, or MK_ANYWHERE
 * @size: bytes, aligned like @start; rounded up for MK_ANYWHERE
 * @node: NUMA node to take it from, or NUMA_NO_NODE for any node
 * @name: what /proc/iomem calls it
 *
 * The chunk is hot-removed, so that no stray pointer of this kernel reaches
 * memory another kernel runs on, until mk_chunk_return() adds it again.
 * It is the caller's: only mk_pool_mem_grow() puts one into the pool.
 *
 * A range the caller names may also be RAM no kernel runs on, such as what
 * this kernel took over from a fenced predecessor but never added. The
 * caller vouches that it is RAM.
 *
 * Return: the chunk, or an ERR_PTR(): -EBUSY if a page of the range named
 * cannot be moved elsewhere or something else is there.
 */
struct mk_chunk *mk_chunk_take(phys_addr_t start, size_t size, int node,
			       const char *name)
{
	struct mk_chunk *chunk;
	struct resource *res;
	int ret;

	if (start == MK_ANYWHERE)
		size = ALIGN(size, MHP_SUBSECTIONS_ALIGN);
	else if (!IS_ALIGNED(start | size, MHP_SUBSECTIONS_ALIGN))
		return ERR_PTR(-EINVAL);
	if (!size)
		return ERR_PTR(-EINVAL);
	if (node != NUMA_NO_NODE && (node < 0 || node >= MAX_NUMNODES ||
				     !node_online(node)))
		return ERR_PTR(-EINVAL);

	chunk = kzalloc_obj(*chunk, GFP_KERNEL);
	if (!chunk)
		return ERR_PTR(-ENOMEM);

	if (start == MK_ANYWHERE)
		ret = mk_take_anywhere(chunk, size, node);
	else if (region_intersects(start, size, IORESOURCE_SYSTEM_RAM,
				   IORES_DESC_NONE) == REGION_INTERSECTS)
		ret = mk_take_range(chunk, start, size);
	else
		ret = mk_claim_range(chunk, start, node);
	if (ret)
		goto err_free;

	res = &chunk->range.res;
	res->name = name;
	res->end = res->start + size - 1;
	res->flags = IORESOURCE_BUSY | IORESOURCE_MEM;
	res->desc = IORES_DESC_RESERVED;
	if (chunk->claimed) {
		ret = request_resource(&iomem_resource, res);
		if (ret)
			goto err_free;
	} else if (insert_resource(&iomem_resource, res)) {
		pr_warn("chunk %pa not registered in /proc/iomem\n", &res->start);
	}
	return chunk;

err_free:
	kfree(chunk);
	return ERR_PTR(ret);
}

/**
 * mk_chunk_return() - Give a chunk back to this kernel
 * @chunk: what mk_chunk_take() returned, freed here
 */
void mk_chunk_return(struct mk_chunk *chunk)
{
	struct resource *res = &chunk->range.res;
	struct zone *zone = chunk->zone;
	int ret;

	if (res->parent)
		remove_resource(res);

	if (!zone)
		zone = zone_for_pfn_range(MMOP_ONLINE_KERNEL, chunk->node, NULL,
					  PHYS_PFN(res->start),
					  PHYS_PFN(resource_size(res)));
	ret = add_and_online_subsections(zone, res->start, resource_size(res),
					 "System RAM");
	if (ret)
		pr_err("%pa-%pa could not be given back to the kernel: %d\n",
		       &res->start, &res->end, ret);
	kfree(chunk);
}

/**
 * mk_chunk_drop() - Let go of a claimed chunk without taking its memory
 * @chunk: what mk_chunk_take() returned with @claimed set, freed here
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
