// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel Messaging System
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * Typed messages between kernels, on top of the IPI ring
 */

#define pr_fmt(fmt) "multikernel: " fmt

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/spinlock.h>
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
	struct mk_ipi_handler *ipi_handler;
};

/* Only walked to register and unregister; a message finds its handler by ctx */
static LIST_HEAD(mk_msg_type_handlers);
static DEFINE_MUTEX(mk_msg_type_handlers_lock);

static void mk_request_complete(struct mk_instance *from, u32 msg_type, u64 seq,
				const void *reply, u32 reply_len);

static void mk_message_ipi_callback(struct mk_ipi_data *data,
				    struct mk_instance *from, void *ctx)
{
	struct mk_msg_type_handler *type_handler = ctx;
	struct mk_message *msg = (struct mk_message *)data->buffer;
	size_t data_size;
	u32 payload_len;

	/*
	 * The slot is shared memory its sender can still write: check and
	 * use one copy of each size, or the payload can run past the slot.
	 */
	data_size = READ_ONCE(data->data_size);
	if (data_size < sizeof(*msg) || data_size > MK_MAX_DATA_SIZE) {
		pr_warn_ratelimited("message 0x%x of %zu bytes dropped\n",
				    type_handler->msg_type, data_size);
		return;
	}

	payload_len = READ_ONCE(msg->payload_len);
	if (payload_len > data_size - sizeof(*msg)) {
		pr_warn_ratelimited("message 0x%x with a payload of %u bytes in %zu dropped\n",
				    type_handler->msg_type, payload_len,
				    data_size - sizeof(*msg));
		return;
	}

	if (READ_ONCE(msg->flags) & MK_MSG_REPLY) {
		mk_request_complete(from, type_handler->msg_type,
				    READ_ONCE(msg->seq), msg->payload, payload_len);
		return;
	}

	type_handler->msg_handler(from, type_handler->msg_type,
				  READ_ONCE(msg->msg_subtype), READ_ONCE(msg->seq),
				  payload_len ? msg->payload : NULL, payload_len,
				  type_handler->context);
}

/**
 * mk_register_msg_handler - Register the handler of a message type
 * @msg_type: Message type to handle
 * @handler: Handler function, called with interrupts off
 * @ctx: Context pointer passed to @handler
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
	type_handler->ipi_handler =
		multikernel_register_handler(mk_message_ipi_callback,
					     type_handler, msg_type);
	if (!type_handler->ipi_handler) {
		kfree(type_handler);
		return -ENOMEM;
	}

	list_add(&type_handler->list, &mk_msg_type_handlers);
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

	guard(mutex)(&mk_msg_type_handlers_lock);

	list_for_each_entry(type_handler, &mk_msg_type_handlers, list) {
		if (type_handler->msg_type != msg_type ||
		    type_handler->msg_handler != handler)
			continue;

		list_del(&type_handler->list);
		multikernel_unregister_handler(type_handler->ipi_handler);
		kfree(type_handler);
		return;
	}
}
EXPORT_SYMBOL_GPL(mk_unregister_msg_handler);

static int mk_message_send(struct mk_instance *instance, u32 msg_type,
			   u32 subtype, u64 seq, u32 flags, void *payload,
			   u32 payload_len)
{
	struct mk_message *msg;
	size_t size;
	int ret;

	if (payload_len > MK_MAX_DATA_SIZE - sizeof(*msg))
		return -EMSGSIZE;
	size = struct_size(msg, payload, payload_len);

	msg = kzalloc(size, GFP_ATOMIC);
	if (!msg)
		return -ENOMEM;

	msg->msg_type = msg_type;
	msg->msg_subtype = subtype;
	msg->seq = seq;
	msg->flags = flags;
	msg->payload_len = payload_len;
	if (payload && payload_len)
		memcpy(msg->payload, payload, payload_len);

	ret = mk_ipi_send(instance, msg, size, msg_type);
	kfree(msg);

	/* A stopped instance is no news to the caller that reports it */
	if (ret < 0 && ret != -EHOSTDOWN)
		pr_err("message 0x%x/0x%x not sent to instance %d: %d\n",
		       msg_type, subtype, instance->id, ret);
	return ret;
}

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
		       void *payload, u32 payload_len)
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
		    void *payload, u32 payload_len)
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
		if (!xchg(&to->chan.silent, true))
			pr_err("instance %d did not answer; nothing more is sent to it\n",
			       to->id);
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
	return mk_message_send(to, msg_type, subtype, seq, MK_MSG_REPLY, payload,
			       payload_len);
}
EXPORT_SYMBOL_GPL(mk_reply);
