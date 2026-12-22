// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel Messaging System
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * Typed messages between kernels, on the IPI ring
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/rculist.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
#include <linux/srcu.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/multikernel.h>

#include "internal.h"

struct mk_msg_type_handler {
	struct list_head list;
	u32 msg_type;
	mk_msg_handler_t msg_handler;
	void *context;
};

/* Walked under SRCU, as the handlers of what goes to a worker may sleep */
static LIST_HEAD(mk_msg_type_handlers);
DEFINE_STATIC_SRCU(mk_msg_handlers_srcu);
static DEFINE_MUTEX(mk_msg_type_handlers_lock);

static void mk_request_complete(struct mk_instance *from, u32 msg_type, u64 seq,
				const void *reply, u32 reply_len);

/*
 * Both ends go by this: the sender picks the ring, and the receiver drops
 * what came in on another, or a peer could have a handler that sleeps run
 * in the interrupt. Replies are always handled there: a requester may be
 * polling for one with interrupts off.
 */
static enum mk_ring mk_msg_ring(u32 msg_type, u32 flags)
{
	if (flags & MK_MSG_REPLY)
		return MK_RING_IRQ;

	switch (msg_type) {
	case MK_MSG_IO:
	case MK_MSG_RESOURCE:
		return MK_RING_WORK;
	case MK_MSG_NETWORK:
		return MK_RING_VSOCK;
	default:
		return MK_RING_IRQ;
	}
}

static int mk_message_send(struct mk_instance *to, u32 msg_type, u32 subtype,
			   u64 seq, u32 flags, const void *payload,
			   u32 payload_len)
{
	return mk_ipi_send(to, mk_msg_ring(msg_type, flags), msg_type, subtype,
			   seq, flags, payload, payload_len);
}

/**
 * mk_message_receive - Hand a message to its handler
 * @msg: The message, which its sender can still write if it is in the ring
 * @size: Its size, checked to be that of a message
 * @ring_id: The ring it came in on
 * @from: The kernel that sent it
 */
void mk_message_receive(struct mk_message *msg, u32 size,
			enum mk_ring ring_id, struct mk_instance *from)
{
	u32 payload_len = size - offsetof(struct mk_message, payload);
	u32 msg_type = READ_ONCE(msg->msg_type);
	u32 flags = READ_ONCE(msg->flags);
	struct mk_msg_type_handler *type_handler;

	if (mk_msg_ring(msg_type, flags) != ring_id) {
		pr_warn_ratelimited("message 0x%x on ring %d dropped\n",
				    msg_type, ring_id);
		return;
	}

	if (flags & MK_MSG_REPLY) {
		mk_request_complete(from, msg_type, READ_ONCE(msg->seq),
				    msg->payload, payload_len);
		return;
	}

	guard(srcu)(&mk_msg_handlers_srcu);
	list_for_each_entry_srcu(type_handler, &mk_msg_type_handlers, list,
				 srcu_read_lock_held(&mk_msg_handlers_srcu)) {
		if (type_handler->msg_type != msg_type)
			continue;
		type_handler->msg_handler(from, msg_type,
					  READ_ONCE(msg->msg_subtype),
					  READ_ONCE(msg->seq),
					  payload_len ? msg->payload : NULL,
					  payload_len, type_handler->context);
		return;
	}
}

/**
 * mk_register_msg_handler - Register the handler of a message type
 * @msg_type: Message type to handle
 * @handler: Handler function
 * @ctx: Context pointer passed to @handler
 *
 * The type decides where @handler runs, see mk_msg_ring(). For one on
 * MK_RING_IRQ that is an interrupt that is never threaded, or under the
 * raw locks of a kernel that polls for a reply: it cannot allocate or take
 * a lock that sleeps on any configuration. Any other runs in a worker, on
 * a copy the sender cannot write, one message of the ring at a time.
 *
 * Return: 0 on success, -EEXIST if the type has a handler, or another
 * negative error code.
 */
int mk_register_msg_handler(u32 msg_type, mk_msg_handler_t handler, void *ctx)
{
	struct mk_msg_type_handler *type_handler;

	if (!handler)
		return -EINVAL;

	guard(mutex)(&mk_msg_type_handlers_lock);

	list_for_each_entry(type_handler, &mk_msg_type_handlers, list) {
		if (type_handler->msg_type == msg_type)
			return -EEXIST;
	}

	type_handler = kzalloc_obj(*type_handler, GFP_KERNEL);
	if (!type_handler)
		return -ENOMEM;

	type_handler->msg_type = msg_type;
	type_handler->msg_handler = handler;
	type_handler->context = ctx;
	list_add_rcu(&type_handler->list, &mk_msg_type_handlers);
	return 0;
}
EXPORT_SYMBOL_GPL(mk_register_msg_handler);

/**
 * mk_unregister_msg_handler - Unregister the handler of a message type
 * @msg_type: Message type
 * @handler: The handler registered for it
 *
 * The handler is not running any more when this returns. Must not be
 * called from a message handler.
 */
void mk_unregister_msg_handler(u32 msg_type, mk_msg_handler_t handler)
{
	struct mk_msg_type_handler *type_handler;

	scoped_guard(mutex, &mk_msg_type_handlers_lock) {
		list_for_each_entry(type_handler, &mk_msg_type_handlers, list) {
			if (type_handler->msg_type == msg_type &&
			    type_handler->msg_handler == handler) {
				list_del_rcu(&type_handler->list);
				goto found;
			}
		}
		return;
	}
found:
	synchronize_srcu(&mk_msg_handlers_srcu);
	kfree(type_handler);
}
EXPORT_SYMBOL_GPL(mk_unregister_msg_handler);

/**
 * mk_send_message_to - Send a message to an instance
 * @instance: Target instance, a reference held by the caller
 * @msg_type: Message type
 * @subtype: Message subtype
 * @payload: Payload, or NULL
 * @payload_len: Length of @payload
 *
 * Does not sleep, so it can be called with interrupts off.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_send_message_to(struct mk_instance *instance, u32 msg_type, u32 subtype,
		       const void *payload, u32 payload_len)
{
	return mk_message_send(instance, msg_type, subtype, 0, 0, payload,
			       payload_len);
}
EXPORT_SYMBOL_GPL(mk_send_message_to);

/**
 * mk_send_message - Send a message to an instance known by its ID
 * @instance_id: Target instance ID
 * @msg_type: Message type
 * @subtype: Message subtype
 * @payload: Payload, or NULL
 * @payload_len: Length of @payload
 *
 * Looking the instance up may sleep.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_send_message(int instance_id, u32 msg_type, u32 subtype,
		    const void *payload, u32 payload_len)
{
	struct mk_instance *instance = mk_instance_find(instance_id);
	int ret;

	if (!instance)
		return -EINVAL;

	ret = mk_send_message_to(instance, msg_type, subtype, payload,
				 payload_len);
	mk_instance_put(instance);
	return ret;
}
EXPORT_SYMBOL_GPL(mk_send_message);

/**
 * mk_send_message_wait - Send a message once there is room for it
 * @instance_id: Target instance ID
 * @msg_type: Message type
 * @subtype: Message subtype
 * @payload: Payload, or NULL
 * @payload_len: Length of @payload
 *
 * For bulk data, which has a ring of its own. Only one caller at a time per
 * instance. Not from a message handler: the peer's may be waiting for this
 * kernel to make room.
 *
 * Return: 0 on success, -EHOSTDOWN if the instance stopped or does not
 * answer, or another negative error code.
 */
int mk_send_message_wait(int instance_id, u32 msg_type, u32 subtype,
			 const void *payload, u32 payload_len)
{
	struct mk_instance *instance = mk_instance_find(instance_id);
	int ret;

	if (!instance)
		return -EINVAL;

	do {
		ret = mk_ipi_wait_room(instance, mk_msg_ring(msg_type, 0));
		if (!ret)
			ret = mk_send_message_to(instance, msg_type, subtype,
						 payload, payload_len);
	} while (ret == -ENOSPC);
	mk_instance_put(instance);
	return ret;
}
EXPORT_SYMBOL_GPL(mk_send_message_wait);

/**
 * mk_instance_reachable - Whether messages can be sent to an instance
 * @instance_id: Target instance ID
 *
 * Return: 0, or the error sending one would fail with.
 */
int mk_instance_reachable(int instance_id)
{
	struct mk_instance *instance = mk_instance_find(instance_id);
	int ret;

	if (!instance)
		return -EINVAL;
	ret = mk_ipi_check_peer(instance);
	mk_instance_put(instance);
	return ret;
}
EXPORT_SYMBOL_GPL(mk_instance_reachable);

/* On the requester's stack until the reply is in, or given up on */
struct mk_request {
	struct list_head list;
	struct mk_instance *to;
	u32 msg_type;
	u64 seq;
	void *reply;
	u32 reply_len;
	/* Under mk_requests_lock */
	bool replied;
	int status;
	struct completion done;
};

/*
 * Generous, as the wait spins: an instance that misses it is marked
 * silent, so a dead one costs a single wait.
 */
#define MK_REQUEST_POLL_US	USEC_PER_SEC

static LIST_HEAD(mk_requests);
static DEFINE_RAW_SPINLOCK(mk_requests_lock);
static atomic64_t mk_request_seq;

/*
 * A reply counts only from the instance that was asked: the ring it came
 * in on tells, and nothing its sender wrote does. One nobody waits for
 * any more is dropped.
 */
static void mk_request_complete(struct mk_instance *from, u32 msg_type, u64 seq,
				const void *reply, u32 reply_len)
{
	struct mk_request *r;

	guard(raw_spinlock_irqsave)(&mk_requests_lock);

	list_for_each_entry(r, &mk_requests, list) {
		if (r->to != from || r->seq != seq || r->msg_type != msg_type)
			continue;
		if (r->replied)
			return;

		/* A short reply would leave the requester reading what it never got */
		if (reply_len < r->reply_len)
			r->status = -EBADMSG;
		else
			memcpy(r->reply, reply, r->reply_len);
		r->replied = true;
		complete(&r->done);
		return;
	}

	pr_warn_ratelimited("instance %d answered request %llu of type 0x%x, which nobody waits for\n",
			    from->id, seq, msg_type);
}

static int mk_request_begin(struct mk_request *r, struct mk_instance *to,
			    u32 msg_type, u32 subtype, void *payload,
			    u32 payload_len, void *reply, u32 reply_len)
{
	*r = (struct mk_request) {
		.to = to,
		.msg_type = msg_type,
		.seq = atomic64_inc_return(&mk_request_seq),
		.reply = reply,
		.reply_len = reply_len,
	};
	init_completion(&r->done);

	scoped_guard(raw_spinlock_irqsave, &mk_requests_lock)
		list_add(&r->list, &mk_requests);

	return mk_message_send(to, msg_type, subtype, r->seq, 0, payload,
			       payload_len);
}

/* Off the list before the stack frame goes: a late reply finds nothing */
static int mk_request_end(struct mk_request *r, int ret)
{
	guard(raw_spinlock_irqsave)(&mk_requests_lock);

	list_del(&r->list);
	/* A reply that beat the removal counts, even past the timeout */
	return r->replied ? r->status : ret;
}

/**
 * mk_request - Send a request to an instance and sleep until its reply
 * @to: Instance to ask, a reference held by the caller
 * @msg_type: Message type
 * @subtype: Message subtype
 * @payload: Request, or NULL
 * @payload_len: Length of @payload
 * @reply: Where the reply's payload is copied, or NULL
 * @reply_len: Bytes of reply expected at the least, and copied
 * @timeout_ms: How long to wait
 *
 * Return: 0 once the reply is in @reply, -ETIMEDOUT if none came in time,
 * -EBADMSG if it was shorter than @reply_len, or another negative error
 * code if the request could not be sent.
 */
int mk_request(struct mk_instance *to, u32 msg_type, u32 subtype,
	       void *payload, u32 payload_len, void *reply, u32 reply_len,
	       unsigned int timeout_ms)
{
	struct mk_request r;
	int ret;

	ret = mk_request_begin(&r, to, msg_type, subtype, payload, payload_len,
			       reply, reply_len);
	if (!ret && !wait_for_completion_timeout(&r.done,
						 msecs_to_jiffies(timeout_ms)))
		ret = -ETIMEDOUT;

	ret = mk_request_end(&r, ret);
	if (ret == -ETIMEDOUT)
		pr_err("instance %d did not answer request 0x%x/0x%x\n",
		       to->id, msg_type, subtype);
	return ret;
}
EXPORT_SYMBOL_GPL(mk_request);

/**
 * mk_request_poll - Send a request to an instance and poll for its reply
 * @to: Instance to ask, a reference held by the caller
 * @msg_type: Message type
 * @subtype: Message subtype
 * @payload: Request, or NULL
 * @payload_len: Length of @payload
 * @reply: Where the reply's payload is copied, or NULL
 * @reply_len: Bytes of reply expected at the least, and copied
 *
 * Callable with interrupts off: the message line's interrupt may never be
 * taken here, so the wait polls the line. Not from a message handler,
 * which is that interrupt.
 *
 * Return: 0 once the reply is in @reply, -EHOSTDOWN if @to is silent or
 * the reply did not come in time, which makes @to silent, -EBADMSG if it
 * was shorter than @reply_len, or another negative error code if the
 * request could not be sent.
 */
int mk_request_poll(struct mk_instance *to, u32 msg_type, u32 subtype,
		    void *payload, u32 payload_len, void *reply, u32 reply_len)
{
	struct mk_request r;
	ktime_t deadline;
	int ret;

	if (WARN_ON_ONCE(mk_ipi_in_drain()))
		return -EDEADLK;

	ret = mk_request_begin(&r, to, msg_type, subtype, payload, payload_len,
			       reply, reply_len);
	deadline = ktime_add_us(ktime_get(), MK_REQUEST_POLL_US);
	while (!ret && !completion_done(&r.done)) {
		mk_ipi_poll(to);
		if (ktime_after(ktime_get(), deadline))
			ret = -ETIMEDOUT;
		else
			udelay(1);
	}

	ret = mk_request_end(&r, ret);
	if (ret == -ETIMEDOUT) {
		if (!xchg(&to->chan.silent, true)) {
			pr_err("instance %d did not answer; nothing more is sent to it\n",
			       to->id);
			swake_up_one(&to->chan.tx_wait);
		}
		ret = -EHOSTDOWN;
	}
	return ret;
}
EXPORT_SYMBOL_GPL(mk_request_poll);

/**
 * mk_reply - Answer a request
 * @to: Instance the request came from, as its handler was given it
 * @msg_type: Message type of the request
 * @subtype: Message subtype of the request
 * @seq: Sequence number of the request; with 0 nobody waits, and nothing is sent
 * @payload: Reply, or NULL
 * @payload_len: Length of @payload
 *
 * Does not sleep, so it can be called with interrupts off.
 *
 * Return: 0 on success, negative error code on failure.
 */
int mk_reply(struct mk_instance *to, u32 msg_type, u32 subtype, u64 seq,
	     void *payload, u32 payload_len)
{
	if (!seq)
		return 0;
	return mk_message_send(to, msg_type, subtype, seq, MK_MSG_REPLY,
			       payload, payload_len);
}
EXPORT_SYMBOL_GPL(mk_reply);
