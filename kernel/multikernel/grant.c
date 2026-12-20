// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * The memory an instance was granted, mapped once in this kernel for
 * whatever serves the instance's devices in place.
 *
 * Instance memory is hot-removed from this kernel and so is not in its
 * direct map. Each region is mapped when the instance is given it and
 * unmapped when it is taken back, and a lookup sees the regions as they
 * are now: memory the instance gave up is no longer reachable through
 * it, whatever the instance's devices still hold.
 *
 * Lookups run under RCU. A backend that keeps an address beyond one
 * pins the range: a region with a pin in it cannot be taken back.
 */

#include <linux/io.h>
#include <linux/multikernel.h>
#include <linux/range.h>
#include <linux/rcupdate.h>
#include <linux/slab.h>
#include <linux/vringh.h>

#include "internal.h"

struct mk_grant_region {
	phys_addr_t start;
	phys_addr_t end;	/* inclusive */
	void *va;
	bool closing;		/* being taken back: no new pins */
};

struct mk_grant {
	struct rcu_head rcu;
	unsigned int nr;
	struct mk_grant_region regions[] __counted_by(nr);
};

struct mk_grant_pin {
	struct list_head list;
	struct mk_instance *instance;
	struct range range;
};

/* Serializes every change of an instance's grant and of its pins */
static DEFINE_MUTEX(mk_grant_lock);

static const struct mk_grant_region *
mk_grant_find(const struct mk_grant *grant, phys_addr_t pa, size_t len)
{
	unsigned int i;

	if (!grant || !len || pa + len - 1 < pa)
		return NULL;
	for (i = 0; i < grant->nr; i++) {
		const struct mk_grant_region *r = &grant->regions[i];

		if (pa >= r->start && pa + len - 1 <= r->end)
			return r;
	}
	return NULL;
}

/**
 * mk_grant_va - Where the instance's memory at @pa is mapped here
 * @instance: The instance
 * @pa: Physical address
 * @len: Bytes from @pa that must lie in one region
 *
 * Called under RCU of any flavor. The address is valid there, or for as
 * long as the caller holds a pin that covers it.
 *
 * Return: the address, or NULL if the range is not the instance's memory
 */
void *mk_grant_va(struct mk_instance *instance, phys_addr_t pa, size_t len)
{
	const struct mk_grant_region *r;

	r = mk_grant_find(rcu_dereference_check(instance->grant,
						rcu_read_lock_any_held() ||
						lockdep_is_held(&mk_grant_lock)),
			  pa, len);
	return r ? r->va + (pa - r->start) : NULL;
}
EXPORT_SYMBOL_GPL(mk_grant_va);

/**
 * mk_grant_range - The region of the instance's memory at an address
 * @instance: The instance
 * @pa: Physical address
 * @range: Filled with the region and the offset that maps it here
 *
 * The getrange of a vringh, see vringh_getdesc_kern_range(). Under RCU of
 * any flavor, which the addresses it hands out are valid in.
 *
 * Return: whether @pa is the instance's memory
 */
bool mk_grant_range(struct mk_instance *instance, phys_addr_t pa,
		    struct vringh_range *range)
{
	const struct mk_grant_region *r;

	r = mk_grant_find(rcu_dereference_check(instance->grant,
						rcu_read_lock_any_held()),
			  pa, 1);
	if (!r)
		return false;
	range->start = r->start;
	range->end_incl = r->end;
	range->offset = (u64)(unsigned long)r->va - r->start;
	return true;
}
EXPORT_SYMBOL_GPL(mk_grant_range);

/**
 * mk_grant_ranges - The instance's memory, region by region
 * @instance: The instance
 * @ranges: Filled with the regions
 * @max: The size of @ranges
 *
 * Return: the number of regions, which may exceed @max
 */
unsigned int mk_grant_ranges(struct mk_instance *instance, struct range *ranges,
			     unsigned int max)
{
	const struct mk_grant *grant;
	unsigned int i, nr;

	rcu_read_lock();
	grant = rcu_dereference(instance->grant);
	nr = grant ? grant->nr : 0;
	for (i = 0; i < min(nr, max); i++) {
		ranges[i].start = grant->regions[i].start;
		ranges[i].end = grant->regions[i].end;
	}
	rcu_read_unlock();
	return nr;
}
EXPORT_SYMBOL_GPL(mk_grant_ranges);

/**
 * mk_grant_pin - Keep a range of the instance's memory from being taken back
 * @instance: The instance
 * @pa: Physical address
 * @len: Bytes, in one region
 *
 * May sleep.
 *
 * Return: the pin, ERR_PTR(-EFAULT) if the range is not the instance's
 * memory, or ERR_PTR(-EBUSY) if its region is being taken back
 */
struct mk_grant_pin *mk_grant_pin(struct mk_instance *instance, phys_addr_t pa,
				  size_t len)
{
	const struct mk_grant_region *r;
	struct mk_grant_pin *pin;

	pin = kzalloc_obj(*pin, GFP_KERNEL);
	if (!pin)
		return ERR_PTR(-ENOMEM);

	guard(mutex)(&mk_grant_lock);
	r = mk_grant_find(rcu_dereference_protected(instance->grant,
						    lockdep_is_held(&mk_grant_lock)),
			  pa, len);
	if (!r || r->closing) {
		kfree(pin);
		return ERR_PTR(r ? -EBUSY : -EFAULT);
	}
	pin->instance = instance;
	pin->range.start = pa;
	pin->range.end = pa + len - 1;
	list_add(&pin->list, &instance->grant_pins);
	return pin;
}
EXPORT_SYMBOL_GPL(mk_grant_pin);

void mk_grant_unpin(struct mk_grant_pin *pin)
{
	if (IS_ERR_OR_NULL(pin))
		return;
	scoped_guard(mutex, &mk_grant_lock)
		list_del(&pin->list);
	kfree(pin);
}
EXPORT_SYMBOL_GPL(mk_grant_unpin);

/* A copy of @old with room for @extra more regions, and nothing published */
static struct mk_grant *mk_grant_copy(const struct mk_grant *old, unsigned int extra,
				      gfp_t gfp)
{
	unsigned int nr = (old ? old->nr : 0) + extra;
	struct mk_grant *grant;

	grant = kzalloc_flex(*grant, regions, nr, gfp);
	if (!grant)
		return NULL;
	grant->nr = nr;
	if (old)
		memcpy(grant->regions, old->regions, old->nr * sizeof(*old->regions));
	return grant;
}

static struct mk_grant *mk_grant_locked(struct mk_instance *instance)
{
	return rcu_dereference_protected(instance->grant,
					 lockdep_is_held(&mk_grant_lock));
}

static void mk_grant_publish(struct mk_instance *instance, struct mk_grant *grant)
{
	struct mk_grant *old = mk_grant_locked(instance);

	rcu_assign_pointer(instance->grant, grant);
	if (old)
		kfree_rcu(old, rcu);
}

static int mk_grant_index(const struct mk_grant *grant, phys_addr_t start,
			  size_t size)
{
	unsigned int i;

	for (i = 0; grant && i < grant->nr; i++)
		if (grant->regions[i].start == start &&
		    grant->regions[i].end == start + size - 1)
			return i;
	return -1;
}

/* A region the instance was given, mapped before anyone is told of it */
int mk_grant_add(struct mk_instance *instance, phys_addr_t start, size_t size)
{
	struct mk_grant *grant;
	void *va;

	va = memremap(start, size, MEMREMAP_WB);
	if (!va)
		return -ENOMEM;

	guard(mutex)(&mk_grant_lock);
	grant = mk_grant_copy(mk_grant_locked(instance), 1, GFP_KERNEL);
	if (!grant) {
		memunmap(va);
		return -ENOMEM;
	}
	grant->regions[grant->nr - 1] = (struct mk_grant_region){
		.start = start,
		.end = start + size - 1,
		.va = va,
	};
	mk_grant_publish(instance, grant);
	return 0;
}

/* Small, and never left half done: what a removal depends on cannot fail */
static void mk_grant_set_closing(struct mk_instance *instance, phys_addr_t start,
				 size_t size, bool closing)
{
	struct mk_grant *grant, *old = mk_grant_locked(instance);
	int i = mk_grant_index(old, start, size);

	if (i < 0)
		return;
	grant = mk_grant_copy(old, 0, GFP_KERNEL | __GFP_NOFAIL);
	grant->regions[i].closing = closing;
	mk_grant_publish(instance, grant);
}

/**
 * mk_grant_close - Begin taking a region back
 * @instance: The instance
 * @start: The region
 * @size: Its size
 *
 * Return: 0, or -EBUSY if something pinned memory in the region
 */
int mk_grant_close(struct mk_instance *instance, phys_addr_t start, size_t size)
{
	struct range region = { .start = start, .end = start + size - 1 };
	struct mk_grant_pin *pin;

	guard(mutex)(&mk_grant_lock);
	list_for_each_entry(pin, &instance->grant_pins, list) {
		if (range_overlaps(&pin->range, &region))
			return -EBUSY;
	}
	mk_grant_set_closing(instance, start, size, true);
	return 0;
}

void mk_grant_reopen(struct mk_instance *instance, phys_addr_t start, size_t size)
{
	guard(mutex)(&mk_grant_lock);
	mk_grant_set_closing(instance, start, size, false);
}

/**
 * mk_grant_remove - Stop reaching a region the instance gave up
 * @instance: The instance
 * @start: The region
 * @size: Its size
 *
 * When this returns no lookup returns an address in the region and the
 * region is unmapped. A region that is not in the grant is ignored.
 */
void mk_grant_remove(struct mk_instance *instance, phys_addr_t start, size_t size)
{
	struct mk_grant *grant, *old;
	void *va;
	int i;

	scoped_guard(mutex, &mk_grant_lock) {
		old = mk_grant_locked(instance);
		i = mk_grant_index(old, start, size);
		if (i < 0)
			return;
		va = old->regions[i].va;

		grant = kzalloc_flex(*grant, regions, old->nr - 1,
				     GFP_KERNEL | __GFP_NOFAIL);
		grant->nr = old->nr - 1;
		memcpy(grant->regions, old->regions, i * sizeof(*old->regions));
		memcpy(grant->regions + i, old->regions + i + 1,
		       (old->nr - i - 1) * sizeof(*old->regions));
		rcu_assign_pointer(instance->grant, grant);
	}
	synchronize_rcu();
	kfree(old);
	memunmap(va);
}

/* The instance holds no memory any more */
void mk_grant_free(struct mk_instance *instance)
{
	WARN_ON(!list_empty(&instance->grant_pins));
	kfree(rcu_dereference_protected(instance->grant, true));
	RCU_INIT_POINTER(instance->grant, NULL);
}
