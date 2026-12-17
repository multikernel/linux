// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 */
#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/export.h>
#include <linux/kernel.h>
#include <linux/init.h>
#include <linux/interrupt.h>
#include <linux/irqdomain.h>
#include <linux/smp.h>
#include <linux/percpu.h>
#include <linux/ratelimit.h>
#include <linux/rculist.h>
#include <linux/mutex.h>
#include <linux/slab.h>
#include <linux/multikernel.h>
#include <linux/kexec.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include "internal.h"

struct mk_ipi_handler {
	struct list_head list;
	mk_ipi_callback_t callback;
	void *context;
	unsigned int ipi_type;
};

/* Walked under RCU by a drain, which runs with interrupts off */
static LIST_HEAD(mk_handlers);
static DEFINE_MUTEX(mk_handlers_lock);

static DEFINE_PER_CPU(bool, mk_draining);
static DEFINE_RATELIMIT_STATE(mk_ipi_full_rs, DEFAULT_RATELIMIT_INTERVAL, 1);

/*
 * Ring indices live in memory another kernel instance can write, so every
 * read is masked before it indexes the entry array. An instance that dies
 * mid-update must not be able to walk this kernel off the end of its ring.
 */
static inline unsigned int mk_ring_idx(unsigned int i)
{
	return i & (MK_IPI_RING_SIZE - 1);
}

/**
 * mk_ipi_rx_add - Start draining the ring a child produces on
 * @instance: Child about to run, with its rings freshly cleared
 *
 * Return: 0, or a negative error code if the message line of the channel
 * cannot be had.
 */
int mk_ipi_rx_add(struct mk_instance *instance)
{
	int ret;

	ret = mk_ipi_request_irq(instance);
	if (!ret)
		WRITE_ONCE(instance->chan.rx_on, true);
	return ret;
}

/**
 * mk_ipi_rx_del - Stop draining the ring a child produces on
 * @instance: Child that is no longer running
 *
 * Once this returns, no drain is looking at the instance's ring.
 */
void mk_ipi_rx_del(struct mk_instance *instance)
{
	WRITE_ONCE(instance->chan.rx_on, false);
	if (instance->chan.irq)
		synchronize_hardirq(instance->chan.irq);
}

/**
 * mk_channel_to_child - Open the channel to a child
 * @chan: The channel of the child's record
 * @phys: Its memory, from the pool
 *
 * Nothing is taken from the child until mk_ipi_rx_add().
 */
static void mk_channel_to_child(struct mk_channel *chan, phys_addr_t phys)
{
	struct mk_shared_data *shared = phys_to_virt(phys);

	chan->phys = phys;
	chan->pages = PAGE_ALIGN(sizeof(*shared)) >> PAGE_SHIFT;
	WRITE_ONCE(chan->tx, &shared->to_child);
	WRITE_ONCE(chan->rx, &shared->to_parent);
	WRITE_ONCE(chan->db_tx, &shared->db_to_child);
	WRITE_ONCE(chan->db_rx, &shared->db_to_parent);
}

/**
 * mk_channel_to_parent - Open the channel to the kernel that spawned this one
 * @chan: The channel of the parent's record
 * @shared: Its memory, as the parent allocated it and this kernel mapped it
 * @phys: Where it is
 * @pages: Its size
 *
 * The parent is running, so what it sends is taken from the start.
 */
void mk_channel_to_parent(struct mk_channel *chan,
			  struct mk_shared_data *shared, phys_addr_t phys,
			  u32 pages)
{
	chan->phys = phys;
	chan->pages = pages;
	WRITE_ONCE(chan->tx, &shared->to_parent);
	WRITE_ONCE(chan->rx, &shared->to_child);
	WRITE_ONCE(chan->db_tx, &shared->db_to_parent);
	WRITE_ONCE(chan->db_rx, &shared->db_to_child);
	WRITE_ONCE(chan->rx_on, true);
}

static void mk_channel_close(struct mk_channel *chan)
{
	WRITE_ONCE(chan->tx, NULL);
	WRITE_ONCE(chan->rx, NULL);
	WRITE_ONCE(chan->db_tx, NULL);
	WRITE_ONCE(chan->db_rx, NULL);
	chan->phys = 0;
	chan->pages = 0;
}

/**
 * mk_instance_alloc_ring() - Allocate what a child shares with this kernel
 * @instance: Record of a kernel this one is the parent of
 *
 * The channel and what stops the child live as long as the record, across
 * loads, unloads and re-spawns. Allocating them again is a no-op. They are
 * pool memory: a spawn that takes over keeps them as its own.
 *
 * Return: 0 on success, -ENOMEM on failure.
 */
int mk_instance_alloc_ring(struct mk_instance *instance)
{
	phys_addr_t force_halt, area;

	if (instance->force_halt)
		return 0;

	force_halt = mk_pool_mem_zalloc(PAGE_SIZE);
	if (!force_halt)
		return -ENOMEM;
	area = mk_pool_mem_zalloc(sizeof(struct mk_shared_data));
	if (!area) {
		mk_pool_mem_zfree(force_halt, PAGE_SIZE);
		return -ENOMEM;
	}

	instance->force_halt = phys_to_virt(force_halt);
	instance->force_halt_phys = force_halt;
	mk_channel_to_child(&instance->chan, area);
	mk_doorbell_reset(instance);
	return 0;
}

/**
 * mk_instance_clear_ring() - Unarm a child's marker and empty its channel
 * @instance: Child about to run, which has both
 */
void mk_instance_clear_ring(struct mk_instance *instance)
{
	memset(instance->force_halt, 0, PAGE_SIZE);
	memset(phys_to_virt(instance->chan.phys), 0,
	       sizeof(struct mk_shared_data));
	mk_doorbell_reset(instance);
}

/**
 * mk_instance_free_ring() - Free what a child shares with this kernel, if any
 * @instance: Record that is going away
 */
void mk_instance_free_ring(struct mk_instance *instance)
{
	if (!instance->force_halt)
		return;

	if (instance->chan.irq) {
		free_irq(instance->chan.irq, instance);
		irq_dispose_mapping(instance->chan.irq);
		instance->chan.irq = 0;
	}
	mk_doorbell_destroy(instance);
	mk_pool_mem_zfree(instance->chan.phys, sizeof(struct mk_shared_data));
	mk_channel_close(&instance->chan);
	mk_pool_mem_zfree(instance->force_halt_phys, PAGE_SIZE);
	instance->force_halt = NULL;
	instance->force_halt_phys = 0;
}

/**
 * multikernel_register_handler - Register the handler of an IPI type
 * @callback: Function to call for each message, with interrupts off
 * @ctx: Context pointer passed to the callback
 * @ipi_type: IPI type this handler should process
 *
 * Return: the handler, or NULL on failure.
 */
struct mk_ipi_handler *multikernel_register_handler(mk_ipi_callback_t callback,
						    void *ctx,
						    unsigned int ipi_type)
{
	struct mk_ipi_handler *handler;

	if (!callback)
		return NULL;

	handler = kzalloc_obj(*handler, GFP_KERNEL);
	if (!handler)
		return NULL;

	handler->callback = callback;
	handler->context = ctx;
	handler->ipi_type = ipi_type;

	guard(mutex)(&mk_handlers_lock);
	list_add_rcu(&handler->list, &mk_handlers);
	return handler;
}
EXPORT_SYMBOL_GPL(multikernel_register_handler);

/**
 * multikernel_unregister_handler - Unregister the handler of an IPI type
 * @handler: Handler pointer returned from multikernel_register_handler
 *
 * The callback is not running any more when this returns. Must not be
 * called from a multikernel IPI callback.
 */
void multikernel_unregister_handler(struct mk_ipi_handler *handler)
{
	if (!handler)
		return;

	scoped_guard(mutex, &mk_handlers_lock)
		list_del_rcu(&handler->list);
	synchronize_rcu();
	kfree(handler);
}
EXPORT_SYMBOL_GPL(multikernel_unregister_handler);

/**
 * mk_arm_force_halt - Post the force-halt marker for an instance
 * @instance: Instance about to be NMIed
 *
 * The instance's CPUs test the marker from their NMI handlers, so it
 * must be armed before the NMIs are sent. It stays armed until the
 * kexec path has confirmed every CPU parked and clears it for the next
 * run, which is what makes the NMI rescue idempotent: a
 * repeat force halt still reaches CPUs an earlier one missed.
 *
 * An instance without a channel has no marker: it takes an NMI none of
 * its own sources claims as the demand, see mk_has_pending_shutdown().
 */
void mk_arm_force_halt(struct mk_instance *instance)
{
	u32 *force_halt = READ_ONCE(instance->force_halt);

	if (!force_halt)
		return;

	WRITE_ONCE(*force_halt, 1);
	/* The marker must be visible before the NMIs that test it */
	smp_wmb();
}

/**
 * mk_ipi_send_by_id - Send data to an instance known by its ID
 * @instance_id: Target multikernel instance ID
 * @data: Pointer to data to send
 * @data_size: Size of data
 * @type: User-defined type identifier
 *
 * Looking the ID up takes a mutex, so use mk_ipi_send() with interrupts
 * off.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_ipi_send_by_id(int instance_id, void *data, size_t data_size, unsigned long type)
{
	struct mk_instance *instance = mk_instance_find(instance_id);
	int ret;

	if (!instance)
		return -EINVAL;

	ret = mk_ipi_send(instance, data, data_size, type);
	mk_instance_put(instance);
	return ret;
}

/**
 * mk_ipi_send - Queue data on the ring to an instance and ring its doorbell
 * @instance: Target instance, a reference held by the caller
 * @data: Pointer to data to send
 * @data_size: Size of data
 * @type: User-defined type identifier
 *
 * Does not sleep, so it can be called with interrupts off.
 *
 * Return: 0 on success, -EHOSTDOWN if @instance is not running, -ENOSPC
 * if its ring is full, or another negative error code.
 */
int mk_ipi_send(struct mk_instance *instance, void *data, size_t data_size,
		unsigned long type)
{
	struct mk_ipi_ring *ring;
	struct mk_ipi_data *slot;
	unsigned int head, next_head, tail;

	if (READ_ONCE(instance->state) != MK_STATE_ACTIVE ||
	    READ_ONCE(instance->chan.silent))
		return -EHOSTDOWN;
	if (data_size > MK_MAX_DATA_SIZE)
		return -EINVAL;

	ring = READ_ONCE(instance->chan.tx);
	if (!ring) {
		pr_err("no IPI ring to instance %d\n", instance->id);
		return -ENODEV;
	}

	do {
		head = mk_ring_idx(atomic_read(&ring->head));
		next_head = mk_ring_idx(head + 1);
		tail = mk_ring_idx(atomic_read(&ring->tail));

		if (next_head == tail) {
			/*
			 * Console output reaches this path, so a plain printk
			 * here re-enters the console write that called us and
			 * deadlocks on its lock with interrupts already off.
			 * Rate limited, as that output comes straight back here
			 * while the ring stays full.
			 */
			if (!__ratelimit(&mk_ipi_full_rs))
				return -ENOSPC;
			printk_deferred(KERN_WARNING
					"multikernel: IPI ring full for instance %d (head=%u, tail=%u)\n",
					instance->id, head, tail);
			return -ENOSPC;
		}
	} while (atomic_cmpxchg(&ring->head, head, next_head) != head);

	slot = &ring->entries[head];
	slot->sender_cpu = arch_cpu_physical_id(smp_processor_id());
	slot->type = type;
	if (data && data_size > 0)
		memcpy(slot->buffer, data, data_size);

	/*
	 * data_size publishes the slot: the reader treats a zero as "the
	 * producer has claimed this slot but has not filled it yet" and
	 * waits. Claiming the slot advanced head, so a reader can already
	 * be looking at it; everything above must be visible first.
	 */
	smp_store_release(&slot->data_size, data_size);

	mk_doorbell_ring(instance, MK_DOORBELL_LINE_MSG);
	return 0;
}

static void mk_ipi_dispatch(struct mk_ipi_data *slot, struct mk_instance *from)
{
	unsigned long type = READ_ONCE(slot->type);
	struct mk_ipi_handler *handler;

	guard(rcu)();
	list_for_each_entry_rcu(handler, &mk_handlers, list) {
		if (handler->ipi_type == type) {
			handler->callback(slot, from, handler->context);
			return;
		}
	}
}

static void mk_ipi_drain_ring(struct mk_ipi_ring *ring, struct mk_instance *from)
{
	struct mk_ipi_data *slot;
	unsigned int head, tail;
	size_t data_size;
	int i;

	/* Bounded, so that a peer that keeps sending cannot hold this CPU */
	for (i = 0; i < MK_IPI_RING_SIZE; i++) {
		tail = mk_ring_idx(atomic_read(&ring->tail));
		head = mk_ring_idx(atomic_read(&ring->head));
		if (tail == head)
			break;

		slot = &ring->entries[tail];

		/*
		 * Pairs with the store_release in mk_ipi_send().
		 * Zero means the sender claimed this slot but has not
		 * finished writing it. Leave it alone: skipping it would
		 * drop the message it is about to publish. Its own IPI, or
		 * the next one, brings us back here.
		 *
		 * A sender stopped before publishing leaves its slot zero
		 * forever. Only its own kernel produces on this ring, and
		 * mk_instance_start() clears it before that kernel's
		 * successor runs.
		 */
		data_size = smp_load_acquire(&slot->data_size);
		if (data_size == 0)
			break;

		if (data_size > MK_MAX_DATA_SIZE)
			pr_warn_once("IPI slot %u has bad size %zu\n", tail,
				     data_size);
		else
			mk_ipi_dispatch(slot, from);

		/* Mark consumed so the slot reads as unpublished again */
		slot->data_size = 0;
		atomic_set(&ring->tail, mk_ring_idx(tail + 1));
	}
}

static irqreturn_t mk_ipi_irq(int irq, void *data)
{
	struct mk_instance *peer = data;
	struct mk_ipi_ring *ring = READ_ONCE(peer->chan.rx);

	this_cpu_write(mk_draining, true);
	if (ring && READ_ONCE(peer->chan.rx_on))
		mk_ipi_drain_ring(ring, peer);
	this_cpu_write(mk_draining, false);
	return IRQ_HANDLED;
}

/**
 * mk_ipi_request_irq - Take the messages of a peer
 * @peer: The parent, or a child with a ring
 *
 * Messages are announced on line MK_DOORBELL_LINE_MSG of the channel. Until
 * this is called they wait in the ring with the line pending.
 *
 * Return: 0 or a negative error code.
 */
int mk_ipi_request_irq(struct mk_instance *peer)
{
	unsigned int irq;
	int ret;

	if (peer->chan.irq)
		return 0;
	irq = mk_doorbell_irq(peer, MK_DOORBELL_LINE_MSG, NULL);
	if (!irq)
		return -ENOMEM;
	/* mk_ipi_poll() runs the handler from the caller */
	ret = request_irq(irq, mk_ipi_irq, IRQF_NO_THREAD, "mk-ipi", peer);
	if (ret) {
		irq_dispose_mapping(irq);
		return ret;
	}
	peer->chan.irq = irq;
	return 0;
}

/**
 * mk_ipi_in_drain - Whether this CPU is running a message handler
 *
 * A handler cannot poll for an answer: the interrupt it would run is the
 * one it is in.
 */
bool mk_ipi_in_drain(void)
{
	return this_cpu_read(mk_draining);
}

/**
 * mk_ipi_poll - Take the messages of a peer without waiting for the interrupt
 * @peer: The kernel an answer is expected from
 *
 * See mk_doorbell_poll(). A message whose sender has not rung the line
 * yet is found by the next poll.
 */
void mk_ipi_poll(struct mk_instance *peer)
{
	mk_doorbell_poll(peer, MK_DOORBELL_LINE_MSG);
}

void generic_multikernel_interrupt(void)
{
	mk_doorbell_handle();
}

/**
 * mk_has_pending_shutdown - Check if the host demanded a forcible shutdown
 *
 * Tests the force-halt marker the host arms before NMIing this kernel's
 * CPUs. The marker is host-owned and stays up until the host has
 * confirmed all CPUs parked, so it gives the same answer no matter when
 * each NMI arrives; a message in the ring would not, as the doorbell
 * interrupt can consume it before the NMIs land.
 *
 * A spawn kernel that has no marker cannot be asked anything, so an NMI
 * no local source claims is the only voice the host has left; it is
 * taken as the demand (the caller sits on the unknown-NMI chain).
 *
 * Safe to call from NMI context (a single read of shared memory).
 *
 * Return: true if shutdown requested, false otherwise.
 */
bool mk_has_pending_shutdown(void)
{
	if (!mk_self)
		return false;

	if (!mk_self->force_halt)
		return mk_spawned();

	return mk_force_halt_armed();
}

/**
 * mk_force_halt_armed - Check the force-halt marker alone
 *
 * Unlike mk_has_pending_shutdown(), never true for a kernel without a
 * marker, so it can be tested on NMIs that a local source may own.
 */
bool mk_force_halt_armed(void)
{
	return mk_self && mk_self->force_halt &&
	       READ_ONCE(*mk_self->force_halt);
}
