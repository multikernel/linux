// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * Doorbell lines between two kernels that share a link. A line is a
 * pending bit the sender sets and a route the receiver writes, both in
 * the link's shared memory; the multikernel IPI only says "look". On the
 * receiving side every line is an interrupt of the link's irq domain.
 */
#include <linux/interrupt.h>
#include <linux/irq.h>
#include <linux/irqdomain.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/percpu.h>
#include <linux/rculist.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/multikernel.h>
#include "internal.h"

static_assert(BITS_PER_LONG == MK_DOORBELL_BLOCK);

struct mk_doorbell_rx {
	struct list_head list;
	struct mk_instance *peer;
	struct mk_doorbell_dir *dir;
	struct fwnode_handle *fwnode;
	struct irq_domain *domain;
	/* Per CPU, the unmasked lines that are routed to it */
	unsigned long __percpu *mask;
	raw_spinlock_t lock;		/* cpu[], enabled and the masks' writers */
	DECLARE_BITMAP(enabled, MK_DOORBELL_LINES);
	DECLARE_BITMAP(blocks, MK_DOORBELL_BLOCKS);
	int cpu[MK_DOORBELL_LINES];
};

static LIST_HEAD(mk_doorbell_rx_list);
static DEFINE_MUTEX(mk_doorbell_mutex);

/* The link to the parent is this kernel's own, the one to a child is the child's */
static struct mk_shared_data *mk_doorbell_link(struct mk_instance *peer)
{
	if (peer == READ_ONCE(host_instance))
		return READ_ONCE(mk_self->ipi_data);
	return peer->ipi_phys ? phys_to_virt(peer->ipi_phys) : NULL;
}

static unsigned long *mk_doorbell_word(struct mk_doorbell_dir *dir, unsigned int line)
{
	return (unsigned long *)&dir->pending[line / MK_DOORBELL_BLOCK].bits;
}

static bool mk_doorbell_pending(struct mk_doorbell_dir *dir, unsigned int line)
{
	return test_bit(line % MK_DOORBELL_BLOCK, mk_doorbell_word(dir, line));
}

/**
 * mk_doorbell_ring() - Raise a doorbell line of another kernel
 * @peer: The kernel at the other end of the link
 * @line: The line, as that kernel requested it with mk_doorbell_irq()
 *
 * The pending bit is the event. Whoever sets it owes the interrupt: this
 * sender, or the receiver when it unmasks or reroutes a line it finds
 * pending. A line that is already pending is therefore left alone.
 */
void mk_doorbell_ring(struct mk_instance *peer, unsigned int line)
{
	struct mk_shared_data *link;
	struct mk_doorbell_dir *dir;
	mk_phys_cpu_t cpu;

	if (line >= MK_DOORBELL_LINES || READ_ONCE(peer->state) != MK_STATE_ACTIVE ||
	    READ_ONCE(peer->silent))
		return;
	link = mk_doorbell_link(peer);
	if (!link)
		return;
	dir = peer == READ_ONCE(host_instance) ? &link->db_to_parent : &link->db_to_child;

	if (test_and_set_bit(line % MK_DOORBELL_BLOCK, mk_doorbell_word(dir, line)))
		return;
	/* The receiver writes the route and then looks at the bit */
	smp_mb__after_atomic();
	cpu = READ_ONCE(dir->route[line]);
	if (cpu != MK_PHYS_CPU_INVALID)
		mk_arch_send_ipi(cpu);
}
EXPORT_SYMBOL_GPL(mk_doorbell_ring);

/* Hardirq, on a CPU another kernel sent the multikernel IPI */
void mk_doorbell_handle(void)
{
	struct mk_doorbell_rx *rx;

	list_for_each_entry_rcu(rx, &mk_doorbell_rx_list, list) {
		unsigned long *mine = this_cpu_ptr(rx->mask);
		unsigned int nblocks = min_t(unsigned int, READ_ONCE(rx->dir->nblocks),
					     MK_DOORBELL_BLOCKS);
		unsigned int w, bit;

		for (w = 0; w < nblocks; w++) {
			unsigned long *word = mk_doorbell_word(rx->dir, w * MK_DOORBELL_BLOCK);
			unsigned long hit = READ_ONCE(*word) & READ_ONCE(mine[w]);

			for_each_set_bit(bit, &hit, MK_DOORBELL_BLOCK)
				if (test_and_clear_bit(bit, word))
					generic_handle_domain_irq(rx->domain,
								  w * MK_DOORBELL_BLOCK + bit);
		}
	}
}

/**
 * mk_doorbell_poll() - Take a line without waiting for its interrupt
 * @peer: The kernel at the other end of the link
 * @line: A line whose interrupt is requested
 *
 * For a caller that waits for the line where its interrupt cannot be
 * taken: with interrupts off on the CPU it is routed to, or while
 * stop_machine() holds every CPU. If the line is pending, its handler
 * runs here as it would in the interrupt, or is left to the CPU that is
 * running it already. Not for a threaded handler, and not from the
 * line's own handler.
 */
void mk_doorbell_poll(struct mk_instance *peer, unsigned int line)
{
	struct mk_doorbell_rx *rx;
	unsigned int irq;

	if (line >= MK_DOORBELL_LINES)
		return;
	guard(rcu)();
	rx = READ_ONCE(peer->doorbell);
	if (!rx)
		return;
	irq = irq_find_mapping(rx->domain, line);
	if (irq && test_and_clear_bit(line % MK_DOORBELL_BLOCK,
				      mk_doorbell_word(rx->dir, line)))
		generic_handle_irq_safe(irq);
}
EXPORT_SYMBOL_GPL(mk_doorbell_poll);

static void mk_doorbell_kick_self(struct mk_doorbell_rx *rx, unsigned int line, int cpu)
{
	/* A sender that read the old state set the bit before that */
	smp_mb();
	if (cpu >= 0 && mk_doorbell_pending(rx->dir, line))
		mk_arch_send_ipi(arch_cpu_physical_id(cpu));
}

static void mk_doorbell_irq_ack(struct irq_data *d)
{
}

static void mk_doorbell_irq_mask(struct irq_data *d)
{
	struct mk_doorbell_rx *rx = irq_data_get_irq_chip_data(d);
	unsigned long flags;

	raw_spin_lock_irqsave(&rx->lock, flags);
	__clear_bit(d->hwirq, rx->enabled);
	if (rx->cpu[d->hwirq] >= 0)
		clear_bit(d->hwirq, per_cpu_ptr(rx->mask, rx->cpu[d->hwirq]));
	raw_spin_unlock_irqrestore(&rx->lock, flags);
}

static void mk_doorbell_irq_unmask(struct irq_data *d)
{
	struct mk_doorbell_rx *rx = irq_data_get_irq_chip_data(d);
	unsigned long flags;
	int cpu;

	raw_spin_lock_irqsave(&rx->lock, flags);
	__set_bit(d->hwirq, rx->enabled);
	cpu = rx->cpu[d->hwirq];
	if (cpu >= 0)
		set_bit(d->hwirq, per_cpu_ptr(rx->mask, cpu));
	raw_spin_unlock_irqrestore(&rx->lock, flags);
	mk_doorbell_kick_self(rx, d->hwirq, cpu);
}

static int mk_doorbell_irq_set_affinity(struct irq_data *d,
					const struct cpumask *mask, bool force)
{
	struct mk_doorbell_rx *rx = irq_data_get_irq_chip_data(d);
	unsigned int cpu;
	unsigned long flags;
	bool enabled;
	int old;

	cpu = force ? cpumask_first(mask) :
		      cpumask_any_and_distribute(mask, cpu_online_mask);
	if (cpu >= nr_cpu_ids)
		return -EINVAL;

	raw_spin_lock_irqsave(&rx->lock, flags);
	old = rx->cpu[d->hwirq];
	enabled = test_bit(d->hwirq, rx->enabled);
	if (enabled && old != cpu) {
		set_bit(d->hwirq, per_cpu_ptr(rx->mask, cpu));
		if (old >= 0)
			clear_bit(d->hwirq, per_cpu_ptr(rx->mask, old));
	}
	rx->cpu[d->hwirq] = cpu;
	WRITE_ONCE(rx->dir->route[d->hwirq], arch_cpu_physical_id(cpu));
	raw_spin_unlock_irqrestore(&rx->lock, flags);

	irq_data_update_effective_affinity(d, cpumask_of(cpu));
	if (enabled)
		mk_doorbell_kick_self(rx, d->hwirq, cpu);
	return IRQ_SET_MASK_OK;
}

static int mk_doorbell_irq_retrigger(struct irq_data *d)
{
	struct mk_doorbell_rx *rx = irq_data_get_irq_chip_data(d);

	set_bit(d->hwirq % MK_DOORBELL_BLOCK, mk_doorbell_word(rx->dir, d->hwirq));
	mk_doorbell_kick_self(rx, d->hwirq, READ_ONCE(rx->cpu[d->hwirq]));
	return 1;
}

static struct irq_chip mk_doorbell_chip = {
	.name = "mk-doorbell",
	.irq_ack = mk_doorbell_irq_ack,
	.irq_mask = mk_doorbell_irq_mask,
	.irq_unmask = mk_doorbell_irq_unmask,
	.irq_set_affinity = mk_doorbell_irq_set_affinity,
	.irq_retrigger = mk_doorbell_irq_retrigger,
};

static int mk_doorbell_irq_map(struct irq_domain *d, unsigned int irq,
			       irq_hw_number_t hwirq)
{
	irq_set_chip_and_handler(irq, &mk_doorbell_chip, handle_edge_irq);
	irq_set_chip_data(irq, d->host_data);
	return 0;
}

static void mk_doorbell_irq_unmap(struct irq_domain *d, unsigned int irq)
{
	struct mk_doorbell_rx *rx = d->host_data;
	irq_hw_number_t hwirq = irqd_to_hwirq(irq_get_irq_data(irq));
	unsigned long flags;

	raw_spin_lock_irqsave(&rx->lock, flags);
	__clear_bit(hwirq, rx->enabled);
	if (rx->cpu[hwirq] >= 0)
		clear_bit(hwirq, per_cpu_ptr(rx->mask, rx->cpu[hwirq]));
	rx->cpu[hwirq] = -1;
	WRITE_ONCE(rx->dir->route[hwirq], MK_PHYS_CPU_INVALID);
	raw_spin_unlock_irqrestore(&rx->lock, flags);
}

static const struct irq_domain_ops mk_doorbell_irq_ops = {
	.map = mk_doorbell_irq_map,
	.unmap = mk_doorbell_irq_unmap,
};

/* What the parent keeps in a link, written again after the link was wiped */
static void mk_doorbell_publish(struct mk_doorbell_rx *rx)
{
	struct mk_shared_data *link = container_of(rx->dir, struct mk_shared_data,
						   db_to_parent);
	unsigned int nblocks = find_last_bit(rx->blocks, MK_DOORBELL_BLOCKS) + 1;
	unsigned int line;

	if (nblocks > MK_DOORBELL_BLOCKS)
		nblocks = 0;
	for (line = 0; line < MK_DOORBELL_LINES; line++) {
		int cpu = rx->cpu[line];

		WRITE_ONCE(rx->dir->route[line],
			   cpu >= 0 ? arch_cpu_physical_id(cpu) : MK_PHYS_CPU_INVALID);
	}
	WRITE_ONCE(link->db_to_parent.nblocks, nblocks);
	WRITE_ONCE(link->db_to_child.nblocks, nblocks);
}

static struct mk_doorbell_rx *mk_doorbell_rx_get(struct mk_instance *peer)
{
	bool parent = peer == READ_ONCE(host_instance);
	struct mk_shared_data *link = mk_doorbell_link(peer);
	struct mk_doorbell_rx *rx = peer->doorbell;
	unsigned int line;

	lockdep_assert_held(&mk_doorbell_mutex);
	if (rx || !link)
		return rx;

	rx = kvzalloc_obj(*rx, GFP_KERNEL);
	if (!rx)
		return NULL;
	rx->peer = peer;
	rx->dir = parent ? &link->db_to_child : &link->db_to_parent;
	raw_spin_lock_init(&rx->lock);
	for (line = 0; line < MK_DOORBELL_LINES; line++)
		rx->cpu[line] = -1;

	rx->mask = __alloc_percpu(BITS_TO_LONGS(MK_DOORBELL_LINES) * sizeof(long),
				  __alignof__(long));
	if (!rx->mask)
		goto free;
	rx->fwnode = irq_domain_alloc_named_id_fwnode("mk-doorbell", peer->id);
	if (!rx->fwnode)
		goto free_mask;
	rx->domain = irq_domain_create_linear(rx->fwnode, MK_DOORBELL_LINES,
					      &mk_doorbell_irq_ops, rx);
	if (!rx->domain)
		goto free_fwnode;

	if (!parent) {
		/* The link's own block */
		__set_bit(0, rx->blocks);
		memset64(link->db_to_child.route, MK_PHYS_CPU_INVALID, MK_DOORBELL_LINES);
		mk_doorbell_publish(rx);
	}
	WRITE_ONCE(peer->doorbell, rx);
	list_add_tail_rcu(&rx->list, &mk_doorbell_rx_list);
	return rx;

free_fwnode:
	irq_domain_free_fwnode(rx->fwnode);
free_mask:
	free_percpu(rx->mask);
free:
	kvfree(rx);
	return NULL;
}

/**
 * mk_doorbell_irq() - The interrupt of a line another kernel rings
 * @peer: The kernel at the other end of the link
 * @line: The line
 * @affinity: Managed affinity for it, or NULL
 *
 * The line is delivered once the interrupt is requested. Undone with
 * irq_dispose_mapping().
 *
 * Returns: the interrupt, or 0 if there is no link to @peer or no memory.
 */
unsigned int mk_doorbell_irq(struct mk_instance *peer, unsigned int line,
			     const struct irq_affinity_desc *affinity)
{
	struct mk_doorbell_rx *rx;

	if (line >= MK_DOORBELL_LINES)
		return 0;
	guard(mutex)(&mk_doorbell_mutex);
	rx = mk_doorbell_rx_get(peer);
	return rx ? irq_create_mapping_affinity(rx->domain, line, affinity) : 0;
}

/**
 * mk_doorbell_block_alloc() - Take a block of lines of the link to a child
 * @child: The child, not running
 *
 * A block is MK_DOORBELL_BLOCK lines with the same numbers in both
 * directions, starting at the block number times MK_DOORBELL_BLOCK.
 *
 * Returns: the block number, or a negative error code.
 */
int mk_doorbell_block_alloc(struct mk_instance *child)
{
	struct mk_doorbell_rx *rx;
	unsigned long flags;
	unsigned int block;
	int ret;

	ret = mk_instance_alloc_ring(child);
	if (ret)
		return ret;
	guard(mutex)(&mk_doorbell_mutex);
	rx = mk_doorbell_rx_get(child);
	if (!rx)
		return -ENOMEM;
	block = find_first_zero_bit(rx->blocks, MK_DOORBELL_BLOCKS);
	if (block >= MK_DOORBELL_BLOCKS)
		return -ENOSPC;
	raw_spin_lock_irqsave(&rx->lock, flags);
	__set_bit(block, rx->blocks);
	mk_doorbell_publish(rx);
	raw_spin_unlock_irqrestore(&rx->lock, flags);
	return block;
}

/*
 * A child is about to run on a link that was wiped. Its routes are its
 * own to write, the ones towards this kernel are still valid.
 */
void mk_doorbell_reset(struct mk_instance *child)
{
	struct mk_shared_data *link = mk_doorbell_link(child);
	struct mk_doorbell_rx *rx;
	unsigned long flags;

	if (!link)
		return;
	memset64(link->db_to_child.route, MK_PHYS_CPU_INVALID, MK_DOORBELL_LINES);
	memset64(link->db_to_parent.route, MK_PHYS_CPU_INVALID, MK_DOORBELL_LINES);

	guard(mutex)(&mk_doorbell_mutex);
	rx = child->doorbell;
	if (!rx)
		return;
	raw_spin_lock_irqsave(&rx->lock, flags);
	mk_doorbell_publish(rx);
	raw_spin_unlock_irqrestore(&rx->lock, flags);
}

/* Every interrupt of the link has been disposed of by its user */
void mk_doorbell_destroy(struct mk_instance *peer)
{
	struct mk_doorbell_rx *rx;

	scoped_guard(mutex, &mk_doorbell_mutex) {
		rx = peer->doorbell;
		if (!rx)
			return;
		WRITE_ONCE(peer->doorbell, NULL);
		list_del_rcu(&rx->list);
	}
	synchronize_rcu();
	irq_domain_remove(rx->domain);
	irq_domain_free_fwnode(rx->fwnode);
	free_percpu(rx->mask);
	kvfree(rx);
}
