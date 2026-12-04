// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel Messaging System
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved
 *
 * The multikernel messaging layer on top of IPI infrastructure
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/completion.h>
#include <linux/delay.h>
#include <linux/ktime.h>
#include <linux/multikernel.h>

/* Pending message tracking for request-response pattern */
struct mk_pending_msg {
	u32 msg_type;               /* Message type (e.g., MK_MSG_RESOURCE) */
	u32 operation;              /* Operation subtype (e.g., MK_RES_CPU_ADD) */
	u64 resource_id;            /* Resource identifier (physical CPU ID, PFN, etc.) */
	int result;                 /* Operation result */
	bool completed;             /* The answer arrived; under mk_pending_msgs_lock */
	struct completion done;     /* Completion for waiting */
	struct list_head list;      /* List linkage */
};

static LIST_HEAD(mk_pending_msgs);
static DEFINE_RAW_SPINLOCK(mk_pending_msgs_lock);

/* Per-type message handler registry */
struct mk_msg_type_handler {
	u32 msg_type;
	struct mk_ipi_handler *ipi_handler;
	mk_msg_handler_t msg_handler;
	void *context;
	struct mk_msg_type_handler *next;
};

static struct mk_msg_type_handler *mk_msg_type_handlers;
static raw_spinlock_t mk_msg_type_handlers_lock = __RAW_SPIN_LOCK_UNLOCKED(mk_msg_type_handlers_lock);

/**
 * mk_message_type_ipi_callback - IPI callback to handle incoming messages for a specific type
 * @data: IPI data containing the message
 * @ctx: Context containing the message handler info
 */
static void mk_message_type_ipi_callback(struct mk_ipi_data *data, struct mk_instance *from,
					 void *ctx)
{
	struct mk_msg_type_handler *type_handler = (struct mk_msg_type_handler *)ctx;
	struct mk_message *msg;
	u32 msg_type, msg_subtype;
	void *payload;
	u32 payload_len;
	size_t data_size;

	if (!type_handler || !type_handler->msg_handler) {
		pr_warn("Multikernel message received but no handler registered\n");
		return;
	}

	/* Verify this matches our expected message type */
	if (data->type != type_handler->msg_type) {
		pr_warn("Multikernel message type mismatch: expected 0x%x, got 0x%x\n",
			type_handler->msg_type, data->type);
		return;
	}

	/*
	 * The slot is shared memory its sender can still write: check and
	 * use one copy of each size, or the payload can run past the slot.
	 */
	data_size = READ_ONCE(data->data_size);

	/* Ensure we have at least a message header */
	if (data_size < sizeof(struct mk_message) || data_size > MK_MAX_DATA_SIZE) {
		pr_warn("Multikernel message size invalid: %zu bytes\n", data_size);
		return;
	}

	msg = (struct mk_message *)data->buffer;
	payload_len = READ_ONCE(msg->payload_len);

	/* Validate message structure */
	if (payload_len > data_size - sizeof(struct mk_message)) {
		pr_warn("Multikernel message payload length invalid: %u > %zu\n",
			payload_len, data_size - sizeof(struct mk_message));
		return;
	}

	msg_type = msg->msg_type;
	msg_subtype = msg->msg_subtype;
	payload = payload_len > 0 ? msg->payload : NULL;

	pr_debug("Multikernel message received: type=0x%x, subtype=0x%x, len=%u from CPU %llu\n",
		 msg_type, msg_subtype, payload_len, data->sender_cpu);

	/* Call the registered handler for this message type */
	type_handler->msg_handler(from, msg_type, msg_subtype, payload, payload_len,
				  type_handler->context);
}

/*
 * Pending message tracking for request-response pattern
 */

/**
 * mk_msg_pending_add - Register a pending operation awaiting response
 * @msg_type: Message type
 * @operation: Operation subtype
 * @resource_id: Resource identifier
 *
 * Returns pointer to pending message structure, or NULL on failure
 */
struct mk_pending_msg *mk_msg_pending_add(u32 msg_type, u32 operation, u64 resource_id)
{
	struct mk_pending_msg *pending;
	unsigned long flags;

	pending = kzalloc(sizeof(*pending), GFP_KERNEL);
	if (!pending)
		return NULL;

	pending->msg_type = msg_type;
	pending->operation = operation;
	pending->resource_id = resource_id;
	pending->result = -ETIMEDOUT;  /* Default to timeout */
	init_completion(&pending->done);

	raw_spin_lock_irqsave(&mk_pending_msgs_lock, flags);
	list_add(&pending->list, &mk_pending_msgs);
	raw_spin_unlock_irqrestore(&mk_pending_msgs_lock, flags);

	return pending;
}

/**
 * mk_msg_pending_complete - Mark a pending operation as complete
 * @msg_type: Message type
 * @operation: Operation subtype
 * @resource_id: Resource identifier
 * @result: Operation result (0 = success, negative = error)
 *
 * Called by response handlers to wake up waiting thread
 *
 * Returns true if a thread waits for this answer and will act on it.
 */
bool mk_msg_pending_complete(u32 msg_type, u32 operation, u64 resource_id, int result)
{
	struct mk_pending_msg *pending;
	unsigned long flags;
	bool found = false;

	raw_spin_lock_irqsave(&mk_pending_msgs_lock, flags);
	list_for_each_entry(pending, &mk_pending_msgs, list) {
		if (pending->msg_type == msg_type &&
		    pending->operation == operation &&
		    pending->resource_id == resource_id) {
			pending->result = result;
			pending->completed = true;
			complete(&pending->done);
			found = true;
			break;
		}
	}
	raw_spin_unlock_irqrestore(&mk_pending_msgs_lock, flags);

	return found;
}

static int __mk_msg_pending_wait(struct mk_pending_msg *pending,
				 unsigned long timeout_ms, bool interruptible)
{
	unsigned long timeout = msecs_to_jiffies(timeout_ms);
	unsigned long flags;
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
	raw_spin_lock_irqsave(&mk_pending_msgs_lock, flags);
	list_del(&pending->list);
	if (pending->completed)
		result = pending->result;
	else
		result = left < 0 ? -EINTR : -ETIMEDOUT;
	raw_spin_unlock_irqrestore(&mk_pending_msgs_lock, flags);

	if (result == -ETIMEDOUT && timeout_ms)
		pr_err("Timeout waiting for operation 0x%x on resource %llu\n",
		       pending->operation, pending->resource_id);
	kfree(pending);

	return result;
}

/**
 * mk_msg_pending_wait - Wait for pending operation to complete
 * @pending: Pending message structure
 * @timeout_ms: Timeout in milliseconds
 *
 * Returns operation result (0 = success, negative = error or timeout)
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

/**
 * mk_send_message - Send a message to another multikernel instance
 * @instance_id: Target multikernel instance ID
 * @msg_type: Message type identifier
 * @subtype: Message subtype
 * @payload: Pointer to payload data (can be NULL)
 * @payload_len: Length of payload data
 *
 * Returns 0 on success, negative error code on failure
 */
static int mk_build_and_send(int instance_id, struct mk_instance *instance,
			     u32 msg_type, u32 subtype, void *payload,
			     u32 payload_len)
{
	struct mk_message *msg;
	size_t total_size;
	int ret;

	/* Calculate total message size */
	total_size = sizeof(struct mk_message) + payload_len;

	/* Check if message fits in IPI buffer */
	if (total_size > MK_MAX_DATA_SIZE) {
		pr_err("Multikernel message too large: %zu > %d bytes\n",
		       total_size, MK_MAX_DATA_SIZE);
		return -EMSGSIZE;
	}

	/* Allocate temporary buffer for message */
	msg = kzalloc(total_size, GFP_ATOMIC);
	if (!msg)
		return -ENOMEM;

	/* Fill in message header */
	msg->msg_type = msg_type;
	msg->msg_subtype = subtype;
	msg->msg_id = 0; /* Could be enhanced with unique IDs later */
	msg->payload_len = payload_len;

	/* Copy payload if provided */
	if (payload && payload_len > 0)
		memcpy(msg->payload, payload, payload_len);

	/* Send via IPI using the message type as IPI type */
	if (instance)
		ret = mk_ipi_send(instance, msg, total_size, msg_type);
	else
		ret = mk_ipi_send_by_id(instance_id, msg, total_size, msg_type);

	/* Clean up temporary buffer */
	kfree(msg);

	if (ret < 0) {
		if (ret != -EHOSTDOWN)
			pr_err("Failed to send multikernel message: %d\n", ret);
		return ret;
	}

	pr_debug("Multikernel message sent: type=0x%x, subtype=0x%x, len=%u to instance %d\n",
		 msg_type, subtype, payload_len, instance_id);

	return 0;
}

int mk_send_message(int instance_id, u32 msg_type, u32 subtype,
		    void *payload, u32 payload_len)
{
	return mk_build_and_send(instance_id, NULL, msg_type, subtype, payload,
				 payload_len);
}
EXPORT_SYMBOL(mk_send_message);

int mk_send_message_to(struct mk_instance *instance, u32 msg_type, u32 subtype,
		       void *payload, u32 payload_len)
{
	return mk_build_and_send(instance->id, instance, msg_type, subtype,
				 payload, payload_len);
}
EXPORT_SYMBOL(mk_send_message_to);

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
 * Returns 0 once the answer is in @answer, -EHOSTDOWN if @to is silent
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

/**
 * mk_register_msg_handler - Register handler for specific message type
 * @msg_type: Message type to handle
 * @handler: Handler function
 * @ctx: Context pointer passed to handler
 *
 * Returns 0 on success, negative error code on failure
 */
int mk_register_msg_handler(u32 msg_type, mk_msg_handler_t handler, void *ctx)
{
	struct mk_msg_type_handler *type_handler;
	unsigned long flags;

	if (!handler)
		return -EINVAL;

	/* Check if handler for this type already exists */
	raw_spin_lock_irqsave(&mk_msg_type_handlers_lock, flags);
	for (type_handler = mk_msg_type_handlers; type_handler; type_handler = type_handler->next) {
		if (type_handler->msg_type == msg_type) {
			raw_spin_unlock_irqrestore(&mk_msg_type_handlers_lock, flags);
			pr_warn("Handler for message type 0x%x already registered\n", msg_type);
			return -EEXIST;
		}
	}
	raw_spin_unlock_irqrestore(&mk_msg_type_handlers_lock, flags);

	/* Allocate new type handler entry */
	type_handler = kzalloc(sizeof(*type_handler), GFP_KERNEL);
	if (!type_handler)
		return -ENOMEM;

	type_handler->msg_type = msg_type;
	type_handler->msg_handler = handler;
	type_handler->context = ctx;

	/* Register IPI handler for this message type */
	type_handler->ipi_handler = multikernel_register_handler(mk_message_type_ipi_callback,
									 type_handler, msg_type);
	if (!type_handler->ipi_handler) {
		pr_err("Failed to register IPI handler for message type 0x%x\n", msg_type);
		kfree(type_handler);
		return -ENOMEM;
	}

	/* Add to type handler list */
	raw_spin_lock_irqsave(&mk_msg_type_handlers_lock, flags);
	type_handler->next = mk_msg_type_handlers;
	mk_msg_type_handlers = type_handler;
	raw_spin_unlock_irqrestore(&mk_msg_type_handlers_lock, flags);

	pr_debug("Registered multikernel message handler for type 0x%x\n", msg_type);
	return 0;
}
EXPORT_SYMBOL(mk_register_msg_handler);

/**
 * mk_unregister_msg_handler - Unregister message handler
 * @msg_type: Message type to unregister
 * @handler: Handler function to remove
 *
 * Returns 0 on success, negative error code on failure
 */
int mk_unregister_msg_handler(u32 msg_type, mk_msg_handler_t handler)
{
	struct mk_msg_type_handler **pp, *type_handler;
	unsigned long flags;
	int found = 0;

	if (!handler)
		return -EINVAL;

	raw_spin_lock_irqsave(&mk_msg_type_handlers_lock, flags);
	pp = &mk_msg_type_handlers;
	while ((type_handler = *pp) != NULL) {
		if (type_handler->msg_type == msg_type && type_handler->msg_handler == handler) {
			*pp = type_handler->next;
			found = 1;
			break;
		}
		pp = &type_handler->next;
	}
	raw_spin_unlock_irqrestore(&mk_msg_type_handlers_lock, flags);

	if (found) {
		/* Unregister the IPI handler */
		if (type_handler->ipi_handler) {
			multikernel_unregister_handler(type_handler->ipi_handler);
		}
		kfree(type_handler);
		pr_debug("Unregistered multikernel message handler for type 0x%x\n", msg_type);
		return 0;
	}

	return -ENOENT;
}
EXPORT_SYMBOL(mk_unregister_msg_handler);

/**
 * mk_messaging_init - Initialize the messaging system
 *
 * Called during multikernel initialization to set up message handling
 * Returns 0 on success, negative error code on failure
 */
int __init mk_messaging_init(void)
{
	/* No global IPI handler needed anymore - handlers are registered per message type */
	pr_info("Multikernel messaging system initialized\n");
	return 0;
}

/**
 * mk_messaging_cleanup - Cleanup the messaging system
 *
 * Called during multikernel cleanup
 */
void mk_messaging_cleanup(void)
{
	struct mk_msg_type_handler *type_handler, *next;
	unsigned long flags;

	/* Clean up all registered message type handlers */
	raw_spin_lock_irqsave(&mk_msg_type_handlers_lock, flags);
	type_handler = mk_msg_type_handlers;
	mk_msg_type_handlers = NULL;
	raw_spin_unlock_irqrestore(&mk_msg_type_handlers_lock, flags);

	while (type_handler) {
		next = type_handler->next;

		/* Unregister IPI handler */
		if (type_handler->ipi_handler) {
			multikernel_unregister_handler(type_handler->ipi_handler);
		}

		kfree(type_handler);
		type_handler = next;
	}

	pr_info("Multikernel messaging system cleaned up\n");
}
