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

	type_handler->msg_handler(from, type_handler->msg_type,
				  READ_ONCE(msg->msg_subtype),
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

/*
 * A request whose answer names it by message type, operation and
 * resource, and whose sender sleeps until the answer is in.
 */
struct mk_pending_msg {
	struct list_head list;
	u32 msg_type;
	u32 operation;
	u64 resource_id;
	int result;
	/* Under mk_pending_msgs_lock */
	bool completed;
	struct completion done;
};

static LIST_HEAD(mk_pending_msgs);
static DEFINE_RAW_SPINLOCK(mk_pending_msgs_lock);

/**
 * mk_msg_pending_add - Expect the answer to a request about to be sent
 * @msg_type: Message type
 * @operation: Operation subtype
 * @resource_id: Resource identifier
 *
 * Return: the entry to wait on, which the wait frees, or NULL.
 */
struct mk_pending_msg *mk_msg_pending_add(u32 msg_type, u32 operation,
					  u64 resource_id)
{
	struct mk_pending_msg *pending;

	pending = kzalloc_obj(*pending, GFP_KERNEL);
	if (!pending)
		return NULL;

	pending->msg_type = msg_type;
	pending->operation = operation;
	pending->resource_id = resource_id;
	init_completion(&pending->done);

	guard(raw_spinlock_irqsave)(&mk_pending_msgs_lock);
	list_add(&pending->list, &mk_pending_msgs);
	return pending;
}

/**
 * mk_msg_pending_complete - Hand an answer to the thread waiting for it
 * @msg_type: Message type
 * @operation: Operation subtype
 * @resource_id: Resource identifier
 * @result: Operation result (0 = success, negative = error)
 *
 * Called from the handler of the answer message.
 *
 * Return: true if a thread waits for this answer and will act on it.
 */
bool mk_msg_pending_complete(u32 msg_type, u32 operation, u64 resource_id,
			     int result)
{
	struct mk_pending_msg *pending;

	guard(raw_spinlock_irqsave)(&mk_pending_msgs_lock);

	list_for_each_entry(pending, &mk_pending_msgs, list) {
		if (pending->msg_type != msg_type ||
		    pending->operation != operation ||
		    pending->resource_id != resource_id)
			continue;

		pending->result = result;
		pending->completed = true;
		complete(&pending->done);
		return true;
	}

	return false;
}

static int __mk_msg_pending_wait(struct mk_pending_msg *pending,
				 unsigned long timeout_ms, bool interruptible)
{
	unsigned long timeout = msecs_to_jiffies(timeout_ms);
	long left = 0;
	int result;

	if (interruptible)
		left = wait_for_completion_interruptible_timeout(&pending->done,
								 timeout);
	else
		wait_for_completion_timeout(&pending->done, timeout);

	/*
	 * An answer that beats the removal was promised a waiter by
	 * mk_msg_pending_complete(), so it counts even past the timeout.
	 */
	scoped_guard(raw_spinlock_irqsave, &mk_pending_msgs_lock) {
		list_del(&pending->list);
		if (pending->completed)
			result = pending->result;
		else
			result = left < 0 ? -EINTR : -ETIMEDOUT;
	}

	/* A wait of no time only takes back an entry whose request never left */
	if (result == -ETIMEDOUT && timeout_ms)
		pr_err("no answer to operation 0x%x on resource %llu\n",
		       pending->operation, pending->resource_id);
	kfree(pending);

	return result;
}

/**
 * mk_msg_pending_wait - Wait for the answer to a request
 * @pending: Entry from mk_msg_pending_add(), freed here
 * @timeout_ms: Timeout in milliseconds
 *
 * Return: the result the answer carried, or -ETIMEDOUT.
 */
int mk_msg_pending_wait(struct mk_pending_msg *pending, unsigned long timeout_ms)
{
	return __mk_msg_pending_wait(pending, timeout_ms, false);
}

/* As above, and a signal ends the wait with -EINTR */
int mk_msg_pending_wait_interruptible(struct mk_pending_msg *pending,
				      unsigned long timeout_ms)
{
	return __mk_msg_pending_wait(pending, timeout_ms, true);
}

/* On the requester's stack until the answer is in, or given up on */
struct mk_sync_request {
	struct list_head list;
	u64 seq;
	void *answer;
	u32 answer_len;
	bool done;
};

/*
 * Generous, as the wait spins: an instance that misses it is marked
 * silent, so a dead one costs a single wait.
 */
#define MK_REQUEST_TIMEOUT_US	USEC_PER_SEC

static LIST_HEAD(mk_sync_requests);
static DEFINE_RAW_SPINLOCK(mk_sync_requests_lock);
static atomic64_t mk_sync_seq;

u64 mk_request_seq(void)
{
	return atomic64_inc_return(&mk_sync_seq);
}
EXPORT_SYMBOL_GPL(mk_request_seq);

/**
 * mk_request_sync - Send a request to an instance and wait for its answer
 * @to: Instance to ask, a reference held by the caller
 * @msg_type: Message type
 * @subtype: Message subtype
 * @seq: Value from mk_request_seq(), also carried in @payload
 * @payload: Request
 * @payload_len: Length of @payload
 * @answer: Where the answer is copied
 * @answer_len: Size of @answer
 *
 * Callable with interrupts off: the message line's interrupt may never be
 * taken here, so the wait polls the line. Not from a message handler,
 * which is that interrupt.
 *
 * Return: 0 once the answer is in @answer, -EHOSTDOWN if @to is silent
 * or the answer did not come in time, which makes @to silent, or another
 * negative error code if the request could not be sent.
 */
int mk_request_sync(struct mk_instance *to, u32 msg_type, u32 subtype, u64 seq,
		    void *payload, u32 payload_len, void *answer, u32 answer_len)
{
	struct mk_sync_request r = {
		.seq = seq,
		.answer = answer,
		.answer_len = answer_len,
	};
	ktime_t deadline;
	int ret;

	if (WARN_ON_ONCE(mk_ipi_in_drain()))
		return -EDEADLK;

	scoped_guard(raw_spinlock_irqsave, &mk_sync_requests_lock)
		list_add(&r.list, &mk_sync_requests);

	ret = mk_send_message_to(to, msg_type, subtype, payload, payload_len);
	deadline = ktime_add_us(ktime_get(), MK_REQUEST_TIMEOUT_US);
	/* Pairs with mk_request_answer(): the answer is copied in before done */
	while (!ret && !smp_load_acquire(&r.done)) {
		mk_ipi_poll(to);
		if (ktime_after(ktime_get(), deadline))
			ret = -ETIMEDOUT;
		else
			udelay(1);
	}

	/* Off the list before the stack frame goes: a late answer finds nothing */
	scoped_guard(raw_spinlock_irqsave, &mk_sync_requests_lock)
		list_del(&r.list);

	if (r.done)
		return 0;
	if (ret == -ETIMEDOUT) {
		if (!xchg(&to->silent, true))
			pr_err("instance %d did not answer; nothing more is sent to it\n",
			       to->id);
		ret = -EHOSTDOWN;
	}
	return ret;
}
EXPORT_SYMBOL_GPL(mk_request_sync);

/**
 * mk_request_answer - Hand an answer to the request waiting for it
 * @seq: The request's sequence number
 * @answer: The answer
 * @answer_len: Its length
 *
 * Called from the handler of the answer message. An answer nobody waits
 * for any more is dropped.
 */
void mk_request_answer(u64 seq, const void *answer, u32 answer_len)
{
	struct mk_sync_request *r;

	guard(raw_spinlock_irqsave)(&mk_sync_requests_lock);

	list_for_each_entry(r, &mk_sync_requests, list) {
		if (r->seq != seq)
			continue;
		memcpy(r->answer, answer, min(answer_len, r->answer_len));
		/* The answer must be visible to a waiter that sees done */
		smp_store_release(&r->done, true);
		return;
	}
}
EXPORT_SYMBOL_GPL(mk_request_answer);
