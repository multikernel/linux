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
#include <linux/multikernel.h>
#include <linux/kexec.h>
#include <linux/io.h>
#include <linux/ioport.h>
#include "internal.h"

static_assert(sizeof(struct mk_message) == MK_MSG_SIZE);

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
	/* Drains hold the lock, in the interrupt and in mk_ipi_poll() alike */
	guard(raw_spinlock_irqsave)(&instance->chan.rx_lock);
	WRITE_ONCE(instance->chan.rx_on, false);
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
 *
 * The parent is running, so what it sends is taken from the start.
 */
void mk_channel_to_parent(struct mk_channel *chan,
			  struct mk_shared_data *shared, phys_addr_t phys)
{
	chan->phys = phys;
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
	mk_message_defer_free(instance);
	mk_doorbell_destroy(instance);
	mk_pool_mem_zfree(instance->chan.phys, sizeof(struct mk_shared_data));
	mk_channel_close(&instance->chan);
	mk_pool_mem_zfree(instance->force_halt_phys, PAGE_SIZE);
	instance->force_halt = NULL;
	instance->force_halt_phys = 0;
}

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

/* Bulk data leaves the other slots to control messages and replies */
#define MK_IPI_RING_BULK	(MK_IPI_RING_SIZE - 16)

static unsigned int mk_ring_used(struct mk_ipi_ring *ring)
{
	return mk_ring_idx(atomic_read(&ring->head) - atomic_read(&ring->tail));
}

/* 0 if @instance takes messages, or why it does not */
int mk_ipi_check_peer(struct mk_instance *instance)
{
	if (READ_ONCE(instance->state) != MK_STATE_ACTIVE ||
	    READ_ONCE(instance->chan.silent))
		return -EHOSTDOWN;
	return READ_ONCE(instance->chan.tx) ? 0 : -ENODEV;
}

static bool mk_ipi_has_room(struct mk_instance *instance)
{
	return mk_ring_used(instance->chan.tx) < MK_IPI_RING_BULK;
}

/* Sleep until the ring to @instance has room for bulk data, or it is down */
int mk_ipi_wait_room(struct mk_instance *instance)
{
	swait_event_idle_exclusive(instance->chan.tx_wait,
				   mk_ipi_check_peer(instance) ||
				   mk_ipi_has_room(instance));
	return mk_ipi_check_peer(instance);
}

/**
 * mk_ipi_send - Write a message into the ring to an instance and ring its doorbell
 * @instance: Target instance, a reference held by the caller
 * @msg_type: Message type
 * @subtype: Message subtype
 * @seq: Sequence number, see struct mk_message
 * @flags: MK_MSG_*
 * @payload: Payload, or NULL
 * @payload_len: Length of @payload
 *
 * Does not sleep, so consoles can send with interrupts off.
 *
 * Return: 0 on success, -EHOSTDOWN if @instance is not running, -ENOSPC
 * if its ring is full, or another negative error code.
 */
int mk_ipi_send(struct mk_instance *instance, u32 msg_type, u32 subtype,
		u64 seq, u32 flags, const void *payload, u32 payload_len)
{
	u32 data_size = offsetof(struct mk_message, payload) + payload_len;
	struct mk_ipi_ring *ring;
	struct mk_message *slot;
	unsigned int head, next_head, tail;
	int ret;

	ret = mk_ipi_check_peer(instance);
	if (ret)
		return ret;
	if (payload_len > MK_MSG_MAX_PAYLOAD)
		return -EMSGSIZE;

	ring = READ_ONCE(instance->chan.tx);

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
	slot->msg_type = msg_type;
	slot->msg_subtype = subtype;
	slot->flags = flags;
	slot->seq = seq;
	if (payload_len)
		memcpy(slot->payload, payload, payload_len);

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

static void mk_ipi_drain_ring(struct mk_ipi_ring *ring, struct mk_instance *from)
{
	struct mk_message *slot;
	unsigned int head, tail;
	bool was_full = false;
	u32 data_size;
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

		/* No room for it yet: the worker comes back for it */
		if (!mk_message_receive(slot, data_size, from))
			break;

		/* Mark consumed so the slot reads as unpublished again */
		slot->data_size = 0;
		atomic_set(&ring->tail, mk_ring_idx(tail + 1));
		/* A sender that missed the new tail has its head seen here */
		smp_mb();
		was_full |= mk_ring_used(ring) + 1 >= MK_IPI_RING_BULK;
	}

	/* The peer may have a sender waiting for room */
	if (was_full)
		mk_doorbell_ring(from, MK_DOORBELL_LINE_MSG);
}

static void mk_ipi_drain(struct mk_instance *peer)
{
	struct mk_ipi_ring *ring = READ_ONCE(peer->chan.rx);

	/* The peer rings the same line when it has made room */
	swake_up_one(&peer->chan.tx_wait);

	this_cpu_write(mk_draining, true);
	if (ring && READ_ONCE(peer->chan.rx_on))
		mk_ipi_drain_ring(ring, peer);
	this_cpu_write(mk_draining, false);
}

static irqreturn_t mk_ipi_irq(int irq, void *data)
{
	struct mk_instance *peer = data;

	guard(raw_spinlock)(&peer->chan.rx_lock);
	mk_ipi_drain(peer);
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
	ret = mk_message_defer_init(peer);
	if (ret)
		return ret;
	irq = mk_doorbell_irq(peer, MK_DOORBELL_LINE_MSG, NULL);
	if (!irq)
		return -ENOMEM;
	/* mk_ipi_poll() drains the ring from the caller, in any context */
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
 * For a caller that waits where the interrupt cannot be taken: with
 * interrupts off on the CPU it is routed to, or under another interrupt's
 * locks. If another CPU is draining the ring, it takes the messages. Not
 * from a message handler.
 */
void mk_ipi_poll(struct mk_instance *peer)
{
	unsigned long flags;

	/* Until then the messages wait, as mk_ipi_request_irq() says */
	if (!READ_ONCE(peer->chan.irq))
		return;
	if (!raw_spin_trylock_irqsave(&peer->chan.rx_lock, flags))
		return;
	mk_ipi_drain(peer);
	raw_spin_unlock_irqrestore(&peer->chan.rx_lock, flags);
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
		return mk_parent();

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
