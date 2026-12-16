// SPDX-License-Identifier: GPL-2.0-only
/*
 * The pool this kernel manages: what it owns but does not use itself,
 * free to assign to its instances.
 *
 * Managing a pool is a role, not an identity: any kernel given a baseline
 * becomes a parent, which is what allows spawn kernels to spawn in turn.
 * The pool's memory is kept in mem.c.
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/cleanup.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>

#include "internal.h"

/*
 * The lock makes each change of what is free atomic, and a reader's copy
 * consistent. It does not order the moves themselves: offlining a CPU or
 * asking a running instance to take one takes far longer than this lock
 * may be held, and those are serialised by mk_overlay_mutex.
 */
static struct {
	bool active;
	struct mk_cpu_set cpus;		/* Parked, owned by nobody */
	struct mutex lock;
} mk_pool = {
	.lock = __MUTEX_INITIALIZER(mk_pool.lock),
};

bool mk_pool_active(void)
{
	return READ_ONCE(mk_pool.active);
}

void mk_pool_activate(void)
{
	WRITE_ONCE(mk_pool.active, true);
}

bool mk_pool_cpu_is_free(mk_phys_cpu_t cpu_id)
{
	guard(mutex)(&mk_pool.lock);
	return mk_cpu_set_contains(&mk_pool.cpus, cpu_id);
}

/**
 * mk_pool_cpus_reserve() - Make room for CPUs about to become free
 * @nr: how many
 *
 * The pool set is the record of which CPUs are parked, so adding to it
 * must not fail once a CPU has parked: reserve while it still runs.
 *
 * Return: 0 on success, -ENOMEM on failure.
 */
int mk_pool_cpus_reserve(unsigned int nr)
{
	guard(mutex)(&mk_pool.lock);
	return mk_cpu_set_reserve(&mk_pool.cpus, nr);
}

int mk_pool_cpu_insert(mk_phys_cpu_t cpu_id)
{
	guard(mutex)(&mk_pool.lock);
	return mk_cpu_set_add(&mk_pool.cpus, cpu_id);
}

void mk_pool_cpu_erase(mk_phys_cpu_t cpu_id)
{
	guard(mutex)(&mk_pool.lock);
	mk_cpu_set_del(&mk_pool.cpus, cpu_id);
}

/**
 * mk_pool_cpus_snapshot() - Add every free CPU to a set of the caller's
 * @dst: set to add to
 *
 * Return: 0 on success, -ENOMEM on failure.
 */
int mk_pool_cpus_snapshot(struct mk_cpu_set *dst)
{
	guard(mutex)(&mk_pool.lock);
	return mk_cpu_set_add_all(dst, &mk_pool.cpus);
}

static bool mk_pool_cpu_lendable(mk_phys_cpu_t phys_cpu, mk_phys_cpu_t kind)
{
	if (!mk_cpu_set_contains(&mk_pool.cpus, phys_cpu)) {
		pr_err("CPU %llu not available in the pool\n", phys_cpu);
		return false;
	}

	if (!mk_arch_cpu_unclaimed(phys_cpu) &&
	    arch_cpu_from_physical_id(phys_cpu) < 0) {
		pr_err("Physical CPU %llu not found in logical CPU map\n",
		       phys_cpu);
		return false;
	}

	if (!mk_cpus_same_kind(phys_cpu, kind)) {
		pr_err("CPU %llu is not of the same kind as CPU %llu\n",
		       phys_cpu, kind);
		return false;
	}
	return true;
}

/**
 * mk_pool_cpus_lend() - Move free CPUs from the pool to an instance
 * @instance: Target instance
 * @cpus: Set of physical CPU IDs to move
 *
 * All of them move or none does.
 *
 * Return: 0 on success, -EBUSY if a CPU is not free in the pool or does
 * not fit the instance, or another negative error code.
 */
int mk_pool_cpus_lend(struct mk_instance *instance,
		      const struct mk_cpu_set *cpus)
{
	unsigned int i, nr = mk_cpu_set_count(cpus);
	mk_phys_cpu_t phys_cpu, kind;
	bool lendable = true;
	int ret;

	if (!cpus || !instance->cpus || !mk_pool_active())
		return -EINVAL;
	if (!nr)
		return 0;

	kind = mk_cpu_set_first(mk_cpu_set_empty(instance->cpus) ?
				cpus : instance->cpus);

	guard(mutex)(&mk_pool.lock);
	mk_cpu_set_for_each(i, phys_cpu, cpus)
		lendable &= mk_pool_cpu_lendable(phys_cpu, kind);
	if (!lendable)
		return -EBUSY;

	ret = mk_cpu_set_reserve(instance->cpus, nr);
	if (ret)
		return ret;

	mk_cpu_set_for_each(i, phys_cpu, cpus) {
		mk_cpu_set_del(&mk_pool.cpus, phys_cpu);
		mk_cpu_set_add(instance->cpus, phys_cpu);
	}
	return 0;
}

/**
 * mk_pool_cpus_return() - Move CPUs from an instance back to the pool
 * @instance: Source instance
 * @cpus: Set of physical CPU IDs to return (may be instance->cpus itself)
 *
 * All of them move or none does.
 *
 * Return: 0 on success, -EINVAL if a CPU is not the instance's, or
 * another negative error code.
 */
int mk_pool_cpus_return(struct mk_instance *instance,
			const struct mk_cpu_set *cpus)
{
	unsigned int i, nr = mk_cpu_set_count(cpus);
	mk_phys_cpu_t phys_cpu;
	bool owned = true;
	int ret;

	if (!cpus || !instance->cpus || !mk_pool_active())
		return -EINVAL;
	if (!nr)
		return 0;

	mk_cpu_set_for_each(i, phys_cpu, cpus) {
		if (!mk_cpu_set_contains(instance->cpus, phys_cpu)) {
			pr_err("CPU %llu not assigned to instance %d (%s)\n",
			       phys_cpu, instance->id, instance->name);
			owned = false;
		}
	}
	if (!owned)
		return -EINVAL;

	guard(mutex)(&mk_pool.lock);
	ret = mk_cpu_set_reserve(&mk_pool.cpus, nr);
	if (ret)
		return ret;

	/*
	 * @cpus may alias instance->cpus (returning everything on
	 * teardown), so walk it back-to-front: a deletion then never
	 * shifts entries the walk has yet to visit.
	 */
	for (i = nr; i-- > 0; ) {
		phys_cpu = cpus->ids[i];
		mk_cpu_set_add(&mk_pool.cpus, phys_cpu);
		mk_cpu_set_del(instance->cpus, phys_cpu);
	}
	return 0;
}
