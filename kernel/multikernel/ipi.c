// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 */
#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/interrupt.h>
#include <linux/io.h>
#include <linux/irqdomain.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/multikernel.h>
#include <linux/percpu.h>
#include <linux/ratelimit.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/swait.h>
#include <linux/workqueue.h>
#include "internal.h"

static_assert(sizeof(struct mk_message) == MK_MSG_SIZE);

static DEFINE_PER_CPU(bool, mk_draining);
static DEFINE_RATELIMIT_STATE(mk_ipi_full_rs, DEFAULT_RATELIMIT_INTERVAL, 1);

/*
 * Ring indices live in memory another kernel instance can write, so every
 * read is masked before it indexes the entry array. An instance that dies
 * mid-update must not be able to walk this kernel off the end of its ring.
 */
static unsigned int mk_ring_idx(unsigned int i)
{
	return i & (MK_IPI_RING_SIZE - 1);
}

/* What a channel takes: a struct mk_shared_data, or the stop part of one */
size_t mk_channel_size(bool messages)
{
	return PAGE_ALIGN(messages ? sizeof(struct mk_shared_data) :
				     offsetof(struct mk_shared_data, to_child));
}

/* Nothing is taken from the child until mk_ipi_rx_add() */
static void mk_channel_to_child(struct mk_channel *chan, phys_addr_t phys,
				bool messages)
{
	struct mk_shared_data *shared = phys_to_virt(phys);

	chan->phys = phys;
	chan->stop_tx = &shared->stop_child;
	chan->stop_rx = &shared->stop_parent;
	if (!messages)
		return;
	WRITE_ONCE(chan->tx, &shared->to_child);
	WRITE_ONCE(chan->rx, &shared->to_parent);
}

/**
 * mk_channel_to_parent - Open the channel to the kernel that spawned this one
 * @chan: The channel of the parent's record
 * @shared: Its memory, as the parent allocated it and this kernel mapped it
 * @phys: Where it is
 * @messages: Whether it has rings and doorbell lines
 *
 * The parent is running, so what it sends is taken from the start.
 */
void mk_channel_to_parent(struct mk_channel *chan,
			  struct mk_shared_data *shared, phys_addr_t phys,
			  bool messages)
{
	chan->phys = phys;
	chan->stop_tx = &shared->stop_parent;
	chan->stop_rx = &shared->stop_child;
	if (!messages)
		return;
	WRITE_ONCE(chan->tx, &shared->to_parent);
	WRITE_ONCE(chan->rx, &shared->to_child);
	WRITE_ONCE(chan->rx_on, true);
}

static void mk_channel_close(struct mk_channel *chan)
{
	WRITE_ONCE(chan->tx, NULL);
	WRITE_ONCE(chan->rx, NULL);
	chan->stop_tx = NULL;
	chan->stop_rx = NULL;
	chan->phys = 0;
}

/**
 * mk_instance_alloc_channel() - Allocate the channel to a child
 * @instance: Record of a kernel this one is the parent of
 * @messages: Whether the two can message each other, or only stop
 *
 * It lives as long as the record, across loads, unloads and re-spawns. It is
 * pool memory: a spawn that takes over keeps it as its own.
 *
 * Return: 0 on success, -ENOMEM on failure.
 */
int mk_instance_alloc_channel(struct mk_instance *instance, bool messages)
{
	phys_addr_t area = mk_pool_mem_zalloc(mk_channel_size(messages));

	if (!area)
		return -ENOMEM;

	mk_channel_to_child(&instance->chan, area, messages);
	mk_doorbell_reset(instance);
	return 0;
}

/**
 * mk_instance_clear_channel() - Empty the channel to a child
 * @instance: Child about to run
 */
void mk_instance_clear_channel(struct mk_instance *instance)
{
	mk_ipi_rx_flush(instance);
	memset(phys_to_virt(instance->chan.phys), 0,
	       mk_channel_size(instance->chan.tx));
	mk_doorbell_reset(instance);
}

static void mk_ipi_free_ring(struct mk_ring_rx *rx)
{
	if (!rx->irq)
		return;

	free_irq(rx->irq, rx);
	irq_dispose_mapping(rx->irq);
	rx->irq = 0;
	if (rx->id == MK_RING_IRQ)
		return;
	cancel_work_sync(&rx->work);
	kfree(rx->msg);
	rx->msg = NULL;
}

/**
 * mk_instance_free_channel() - Free the channel to a child, if there is one
 * @instance: Record that is going away
 */
void mk_instance_free_channel(struct mk_instance *instance)
{
	enum mk_ring i;

	if (!instance->chan.phys)
		return;

	for (i = 0; i < MK_NR_RINGS; i++)
		mk_ipi_free_ring(&instance->chan.ring_rx[i]);
	mk_doorbell_destroy(instance);
	mk_pool_mem_zfree(instance->chan.phys, mk_channel_size(instance->chan.tx));
	mk_channel_close(&instance->chan);
}

/* One slot stays empty, to tell a full ring from an empty one */
#define MK_IPI_RING_FULL	(MK_IPI_RING_SIZE - 1)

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

/* Sleep until a ring to @instance has room, or it is down */
int mk_ipi_wait_room(struct mk_instance *instance, enum mk_ring ring_id)
{
	swait_event_idle_exclusive(instance->chan.tx_wait,
				   mk_ipi_check_peer(instance) ||
				   mk_ring_used(&instance->chan.tx->rings[ring_id]) <
				   MK_IPI_RING_FULL);
	return mk_ipi_check_peer(instance);
}

/* Lockless, as a console can send from any context. NULL if the ring is full. */
static struct mk_message *mk_ring_claim(struct mk_ipi_ring *ring)
{
	unsigned int head, next;

	do {
		head = mk_ring_idx(atomic_read(&ring->head));
		next = mk_ring_idx(head + 1);
		if (next == mk_ring_idx(atomic_read(&ring->tail)))
			return NULL;
	} while (atomic_cmpxchg(&ring->head, head, next) != head);

	return &ring->entries[head];
}

/**
 * mk_ipi_send - Write a message into a ring to an instance and ring its doorbell
 * @instance: Target instance, a reference held by the caller
 * @hdr: Header of the message, whose data_size is not looked at
 * @payload: Payload, or NULL
 * @payload_len: Length of @payload
 *
 * Does not sleep, so consoles can send with interrupts off.
 *
 * Return: 0 on success, -EHOSTDOWN if @instance is not running, -ENOSPC
 * if its ring is full, or another negative error code.
 */
int mk_ipi_send(struct mk_instance *instance, const struct mk_msg_hdr *hdr,
		const void *payload, u32 payload_len)
{
	enum mk_ring ring_id = mk_msg_ring(hdr->msg_type, hdr->flags);
	u32 data_size = offsetof(struct mk_message, payload) + payload_len;
	struct mk_message *slot;
	int ret;

	ret = mk_ipi_check_peer(instance);
	if (ret)
		return ret;
	if (payload_len > MK_MSG_MAX_PAYLOAD)
		return -EMSGSIZE;

	slot = mk_ring_claim(&instance->chan.tx->rings[ring_id]);
	if (!slot) {
		/*
		 * Deferred, as the console write that called us holds its lock.
		 * Rate limited, as this comes back here while the ring is full.
		 */
		if (__ratelimit(&mk_ipi_full_rs))
			printk_deferred(KERN_WARNING
					"multikernel: IPI ring %d full for instance %d\n",
					ring_id, instance->id);
		return -ENOSPC;
	}

	slot->msg_type = hdr->msg_type;
	slot->msg_subtype = hdr->msg_subtype;
	slot->flags = hdr->flags;
	slot->seq = hdr->seq;
	if (payload_len)
		memcpy(slot->payload, payload, payload_len);

	/*
	 * data_size publishes the slot: the reader treats a zero as "the
	 * producer has claimed this slot but has not filled it yet" and
	 * waits. Claiming the slot advanced head, so a reader can already
	 * be looking at it; everything above must be visible first.
	 */
	smp_store_release(&slot->data_size, data_size);

	mk_doorbell_ring(instance, ring_id);
	return 0;
}

static void mk_ipi_take(struct mk_ring_rx *rx, struct mk_message *slot, u32 size)
{
	if (size < offsetof(struct mk_message, payload) || size > sizeof(*slot)) {
		pr_warn_ratelimited("message of %u bytes dropped\n", size);
		return;
	}
	if (rx->msg)
		slot = memcpy(rx->msg, slot, size);
	mk_message_receive(slot, size, rx->id, rx->peer);
}

/* The oldest message in a ring and the size its sender gave it, or NULL */
static struct mk_message *mk_ring_peek(struct mk_ipi_ring *ring, u32 *size)
{
	unsigned int tail = mk_ring_idx(atomic_read(&ring->tail));
	struct mk_message *slot = &ring->entries[tail];

	if (tail == mk_ring_idx(atomic_read(&ring->head)))
		return NULL;

	/*
	 * Pairs with the store_release in mk_ipi_send(). Zero means the
	 * sender claimed this slot but has not finished writing it. Skipping
	 * it would drop the message it is about to publish, whose doorbell
	 * brings us back here.
	 *
	 * A sender stopped before publishing leaves its slot zero forever.
	 * Only its own kernel produces on this ring, and mk_instance_start()
	 * clears it before that kernel's successor runs.
	 */
	*size = smp_load_acquire(&slot->data_size);
	return *size ? slot : NULL;
}

static void mk_ring_consume(struct mk_ipi_ring *ring, struct mk_message *slot)
{
	/* So that the slot reads as unpublished again */
	WRITE_ONCE(slot->data_size, 0);
	/* The sender may reuse the slot once it sees this */
	atomic_set_release(&ring->tail, mk_ring_idx(slot - ring->entries + 1));
	/* A sender that missed the new tail has its head seen after this */
	smp_mb();
}

/*
 * Bounded, so that a peer that keeps sending cannot hold this CPU, or a
 * flush. A ring holds less than that, and what is sent meanwhile has its
 * doorbell rung again, so nothing is left behind.
 */
static void mk_ipi_drain_ring(struct mk_ring_rx *rx)
{
	struct mk_ipi_ring *ring = &rx->peer->chan.rx->rings[rx->id];
	bool was_full = false;
	int i;

	for (i = 0; i < MK_IPI_RING_SIZE; i++) {
		struct mk_message *slot;
		unsigned int used;
		u32 size;

		slot = mk_ring_peek(ring, &size);
		if (!slot)
			break;
		mk_ipi_take(rx, slot, size);
		mk_ring_consume(ring, slot);

		/* The peer may have a sender waiting: let it refill meanwhile */
		used = mk_ring_used(ring);
		was_full |= used + 1 >= MK_IPI_RING_FULL;
		if (was_full && used <= MK_IPI_RING_SIZE / 2) {
			mk_doorbell_ring(rx->peer, rx->id);
			was_full = false;
		}
	}

	if (was_full)
		mk_doorbell_ring(rx->peer, rx->id);
}

/* MK_RING_IRQ, under the channel's rx_lock */
static void mk_ipi_drain(struct mk_ring_rx *rx)
{
	this_cpu_write(mk_draining, true);
	if (READ_ONCE(rx->peer->chan.rx_on))
		mk_ipi_drain_ring(rx);
	this_cpu_write(mk_draining, false);
}

static irqreturn_t mk_ipi_irq(int irq, void *data)
{
	struct mk_ring_rx *rx = data;
	struct mk_channel *chan = &rx->peer->chan;

	/* The peer rings the line of a ring it made room in, too */
	swake_up_one(&chan->tx_wait);

	guard(raw_spinlock)(&chan->rx_lock);
	mk_ipi_drain(rx);
	return IRQ_HANDLED;
}

static irqreturn_t mk_ipi_work_irq(int irq, void *data)
{
	struct mk_ring_rx *rx = data;

	/* Not in the work, which user space can block */
	swake_up_one(&rx->peer->chan.tx_wait);

	if (READ_ONCE(rx->peer->chan.rx_on))
		queue_work(system_dfl_wq, &rx->work);
	return IRQ_HANDLED;
}

static void mk_ipi_work(struct work_struct *work)
{
	struct mk_ring_rx *rx = container_of(work, struct mk_ring_rx, work);

	mk_ipi_drain_ring(rx);
	/* Not before: a packet handled later could connect a socket again */
	if (rx->id == MK_RING_VSOCK && !READ_ONCE(rx->peer->chan.rx_on))
		mk_instance_notify_stopped(rx->peer);
}

static int mk_ipi_request_ring(struct mk_instance *peer, enum mk_ring ring_id)
{
	struct mk_ring_rx *rx = &peer->chan.ring_rx[ring_id];
	irq_handler_t handler = mk_ipi_irq;
	unsigned int irq;
	int ret;

	if (rx->irq)
		return 0;

	rx->peer = peer;
	rx->id = ring_id;
	if (ring_id != MK_RING_IRQ) {
		rx->msg = kmalloc_obj(*rx->msg, GFP_KERNEL);
		if (!rx->msg)
			return -ENOMEM;
		INIT_WORK(&rx->work, mk_ipi_work);
		handler = mk_ipi_work_irq;
	}

	ret = -ENOMEM;
	irq = mk_doorbell_irq(peer, ring_id, NULL);
	if (!irq)
		goto free;
	/* mk_ipi_poll() drains MK_RING_IRQ from the caller, in any context */
	ret = request_irq(irq, handler, IRQF_NO_THREAD, "mk-ipi", rx);
	if (ret)
		goto dispose;
	rx->irq = irq;
	return 0;

dispose:
	irq_dispose_mapping(irq);
free:
	kfree(rx->msg);
	rx->msg = NULL;
	return ret;
}

/**
 * mk_ipi_request_irq - Take the messages of a peer
 * @peer: The parent, or a child with a channel
 *
 * Messages are announced on the doorbell line of their ring. Until this is
 * called they wait in the ring with the line pending.
 *
 * Return: 0 or a negative error code, after which it may be called again.
 */
int mk_ipi_request_irq(struct mk_instance *peer)
{
	enum mk_ring i;
	int ret = 0;

	for (i = 0; i < MK_NR_RINGS && !ret; i++)
		ret = mk_ipi_request_ring(peer, i);
	return ret;
}

/**
 * mk_ipi_rx_add - Start draining the rings a child produces on
 * @instance: Child about to run, with its rings freshly cleared
 *
 * Return: 0, or a negative error code if the message lines of the channel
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
 * mk_ipi_rx_del - Stop draining the rings a peer produces on
 * @instance: Peer that is no longer running
 *
 * Once this returns, what the peer sent has been handled, except on
 * MK_RING_VSOCK: user space can block that work for as long as it likes, so
 * only mk_ipi_rx_flush() waits for it. The work tells the stop notifiers once
 * it is done.
 */
void mk_ipi_rx_del(struct mk_instance *instance)
{
	struct mk_channel *chan = &instance->chan;
	enum mk_ring i;

	/* What drains MK_RING_IRQ holds the lock, mk_ipi_poll() too */
	scoped_guard(raw_spinlock_irqsave, &chan->rx_lock) {
		/* Handle nothing the peer sent after the first time */
		if (!chan->rx_on)
			return;
		WRITE_ONCE(chan->rx_on, false);
	}

	for (i = 0; i < MK_NR_RINGS; i++) {
		struct mk_ring_rx *rx = &chan->ring_rx[i];

		if (i == MK_RING_IRQ || !rx->irq)
			continue;
		synchronize_hardirq(rx->irq);
		/* An interrupt that came too late has queued nothing */
		queue_work(system_dfl_wq, &rx->work);
		if (i != MK_RING_VSOCK)
			flush_work(&rx->work);
	}
}

/**
 * mk_ipi_rx_flush - Wait until all that a stopped child sent has been handled
 * @instance: The child
 *
 * Before its ring is cleared for another run, or its ID can go to another
 * instance. Not under mk_instance_mutex, which the work may take.
 */
void mk_ipi_rx_flush(struct mk_instance *instance)
{
	struct mk_ring_rx *rx = &instance->chan.ring_rx[MK_RING_VSOCK];

	if (rx->irq)
		flush_work(&rx->work);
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
 * Those of MK_RING_IRQ, where answers come. For a caller that waits where
 * the interrupt cannot be taken: with interrupts off on the CPU it is
 * routed to, or under another interrupt's locks. If another CPU is draining
 * the ring, it takes the messages. Not from a message handler.
 */
void mk_ipi_poll(struct mk_instance *peer)
{
	struct mk_ring_rx *rx = &peer->chan.ring_rx[MK_RING_IRQ];
	unsigned long flags;

	/* Until then the messages wait, as mk_ipi_request_irq() says */
	if (!READ_ONCE(rx->irq))
		return;
	if (!raw_spin_trylock_irqsave(&peer->chan.rx_lock, flags))
		return;
	mk_ipi_drain(rx);
	raw_spin_unlock_irqrestore(&peer->chan.rx_lock, flags);
}
