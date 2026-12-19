// SPDX-License-Identifier: GPL-2.0
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved.
 *
 * Multikernel TTY driver
 *
 * A spawn has /dev/ttyMK0, which is also its console when booted with
 * console=ttyMK0. The host reaches the consoles of its spawns through
 * /dev/mktty, in the style of a PTY master:
 *
 *   fd = open("/dev/mktty", O_RDWR);
 *   write(fd, "1\n", 2);    // connect to instance 1
 *   read(fd, buf, len);     // read console output
 *   write(fd, cmd, len);    // send input
 */

#define pr_fmt(fmt) "mktty: " fmt

#include <linux/cleanup.h>
#include <linux/console.h>
#include <linux/init.h>
#include <linux/kfifo.h>
#include <linux/miscdevice.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/poll.h>
#include <linux/slab.h>
#include <linux/tty.h>
#include <linux/tty_flip.h>

#define MKTTY_IPI_TYPE		0x4D4B5459U	/* "MKTY" */
#define MKTTY_MAX_DATA		(MK_MAX_DATA_SIZE - 16)
#define MKTTY_RX_BUF_SIZE	16384

#define MKTTY_MSG_INPUT		1	/* host -> spawn */
#define MKTTY_MSG_OUTPUT	2	/* spawn -> host */

struct mktty_message {
	u32 type;
	u32 console_id;
	u32 len;
	u32 reserved;
	char data[MKTTY_MAX_DATA];
};

static_assert(sizeof(struct mktty_message) == MK_MAX_DATA_SIZE);

#define MKTTY_HDR_SIZE		offsetof(struct mktty_message, data)

/* The sender can still write the slot: the length returned is the one to use */
static int mktty_msg_len(const struct mk_ipi_data *data, u32 type)
{
	const struct mktty_message *msg = (const void *)data->buffer;
	u32 len;

	if (data->data_size < MKTTY_HDR_SIZE || msg->type != type)
		return -EINVAL;

	len = READ_ONCE(msg->len);
	return len <= MKTTY_MAX_DATA ? len : -EINVAL;
}

/*
 * Host side: a misc device, one connection per open file
 */

struct mktty_host_conn {
	struct list_head list;
	int instance_id;		/* -1 until connected */
	wait_queue_head_t wait;
	/* Filled under mktty_host_conns_lock */
	struct kfifo rx;
	/* Serializes the readers of rx */
	struct mutex read_lock;
};

static LIST_HEAD(mktty_host_conns);
static DEFINE_SPINLOCK(mktty_host_conns_lock);

static struct mktty_host_conn *mktty_find_conn(int instance_id)
{
	struct mktty_host_conn *conn;

	list_for_each_entry(conn, &mktty_host_conns, list) {
		if (conn->instance_id == instance_id)
			return conn;
	}
	return NULL;
}

static int mktty_host_open(struct inode *inode, struct file *filp)
{
	struct mktty_host_conn *conn;
	int ret;

	conn = kzalloc_obj(*conn, GFP_KERNEL);
	if (!conn)
		return -ENOMEM;

	ret = kfifo_alloc(&conn->rx, MKTTY_RX_BUF_SIZE, GFP_KERNEL);
	if (ret) {
		kfree(conn);
		return ret;
	}

	conn->instance_id = -1;
	init_waitqueue_head(&conn->wait);
	mutex_init(&conn->read_lock);

	scoped_guard(spinlock_irqsave, &mktty_host_conns_lock)
		list_add(&conn->list, &mktty_host_conns);

	filp->private_data = conn;
	return stream_open(inode, filp);
}

static int mktty_host_release(struct inode *inode, struct file *filp)
{
	struct mktty_host_conn *conn = filp->private_data;

	scoped_guard(spinlock_irqsave, &mktty_host_conns_lock)
		list_del(&conn->list);

	kfifo_free(&conn->rx);
	kfree(conn);
	return 0;
}

static ssize_t mktty_host_read(struct file *filp, char __user *buf,
			       size_t count, loff_t *ppos)
{
	struct mktty_host_conn *conn = filp->private_data;
	unsigned int copied;
	int ret;

	if (READ_ONCE(conn->instance_id) < 0)
		return -ENOTCONN;
	if (!count)
		return 0;

	/* Another reader can empty the buffer between the wait and the copy */
	for (;;) {
		if (kfifo_is_empty(&conn->rx) && (filp->f_flags & O_NONBLOCK))
			return -EAGAIN;

		ret = wait_event_interruptible(conn->wait,
					       !kfifo_is_empty(&conn->rx));
		if (ret)
			return ret;

		scoped_cond_guard(mutex_intr, return -ERESTARTSYS,
				  &conn->read_lock)
			ret = kfifo_to_user(&conn->rx, buf, count, &copied);
		if (copied)
			return copied;
		if (ret)
			return ret;
	}
}

static int mktty_host_connect(struct mktty_host_conn *conn,
			      const char __user *buf, size_t count)
{
	struct mk_instance *instance;
	int id, ret;

	ret = kstrtoint_from_user(buf, count, 10, &id);
	if (ret)
		return ret;
	if (id < 1)
		return -EINVAL;

	instance = mk_instance_find(id);
	if (!instance)
		return -ENODEV;
	mk_instance_put(instance);

	guard(spinlock_irqsave)(&mktty_host_conns_lock);
	conn->instance_id = id;
	return 0;
}

static ssize_t mktty_host_write(struct file *filp, const char __user *buf,
				size_t count, loff_t *ppos)
{
	struct mktty_host_conn *conn = filp->private_data;
	int id = READ_ONCE(conn->instance_id);
	size_t sent, chunk;
	int ret = 0;

	if (id < 0) {
		ret = mktty_host_connect(conn, buf, count);
		return ret ?: count;
	}

	struct mktty_message *msg __free(kfree) = kmalloc_obj(*msg, GFP_KERNEL);
	if (!msg)
		return -ENOMEM;

	msg->type = MKTTY_MSG_INPUT;
	msg->console_id = 0;
	msg->reserved = 0;

	for (sent = 0; sent < count; sent += chunk) {
		chunk = min(count - sent, MKTTY_MAX_DATA);
		if (copy_from_user(msg->data, buf + sent, chunk)) {
			ret = -EFAULT;
			break;
		}
		msg->len = chunk;

		ret = mk_ipi_send_by_id(id, msg, MKTTY_HDR_SIZE + chunk,
					MKTTY_IPI_TYPE);
		if (ret < 0)
			break;
	}

	return sent ?: ret;
}

static __poll_t mktty_host_poll(struct file *filp, poll_table *wait)
{
	struct mktty_host_conn *conn = filp->private_data;
	__poll_t mask = EPOLLOUT | EPOLLWRNORM;

	poll_wait(filp, &conn->wait, wait);

	if (!kfifo_is_empty(&conn->rx))
		mask |= EPOLLIN | EPOLLRDNORM;
	return mask;
}

static const struct file_operations mktty_host_fops = {
	.open		= mktty_host_open,
	.release	= mktty_host_release,
	.read		= mktty_host_read,
	.write		= mktty_host_write,
	.poll		= mktty_host_poll,
};

static struct miscdevice mktty_host_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= "mktty",
	.fops	= &mktty_host_fops,
};

static void mktty_host_ipi_handler(struct mk_ipi_data *data,
				   struct mk_instance *from, void *ctx)
{
	const struct mktty_message *msg = (const void *)data->buffer;
	struct mktty_host_conn *conn;
	int len;

	len = mktty_msg_len(data, MKTTY_MSG_OUTPUT);
	if (len < 0)
		return;

	guard(spinlock_irqsave)(&mktty_host_conns_lock);
	conn = mktty_find_conn(msg->console_id);
	if (!conn)
		return;

	kfifo_in(&conn->rx, msg->data, len);
	wake_up_interruptible(&conn->wait);
}

static int __init mktty_host_init(void)
{
	struct mk_ipi_handler *handler;
	int ret;

	handler = multikernel_register_handler(mktty_host_ipi_handler, NULL,
					       MKTTY_IPI_TYPE);
	if (!handler)
		return -ENOMEM;

	ret = misc_register(&mktty_host_miscdev);
	if (ret)
		multikernel_unregister_handler(handler);
	return ret;
}

/*
 * Spawn side: a tty that is also a console
 */

static struct tty_driver *mktty_spawn_driver;
static struct tty_port mktty_spawn_port;

/* The tty core dereferences the port operations without a check */
static const struct tty_port_operations mktty_spawn_port_ops;

/* Console and tty output can both come with interrupts off */
static struct mktty_message mktty_spawn_msg;
static DEFINE_SPINLOCK(mktty_spawn_msg_lock);

static ssize_t mktty_spawn_send(const u8 *buf, size_t count)
{
	struct mk_instance *host = mk_parent();
	struct mktty_message *msg = &mktty_spawn_msg;
	size_t sent, chunk;
	int ret = 0;

	if (!host)
		return -ENODEV;

	guard(spinlock_irqsave)(&mktty_spawn_msg_lock);

	msg->type = MKTTY_MSG_OUTPUT;
	msg->console_id = mk_self->id;
	msg->reserved = 0;

	for (sent = 0; sent < count; sent += chunk) {
		chunk = min(count - sent, MKTTY_MAX_DATA);
		msg->len = chunk;
		memcpy(msg->data, buf + sent, chunk);

		ret = mk_ipi_send(host, msg, MKTTY_HDR_SIZE + chunk,
				  MKTTY_IPI_TYPE);
		if (ret < 0)
			break;
	}

	return sent ?: ret;
}

static int mktty_spawn_open(struct tty_struct *tty, struct file *filp)
{
	return tty_port_open(tty->port, tty, filp);
}

static void mktty_spawn_close(struct tty_struct *tty, struct file *filp)
{
	tty_port_close(tty->port, tty, filp);
}

static void mktty_spawn_hangup(struct tty_struct *tty)
{
	tty_port_hangup(tty->port);
}

static ssize_t mktty_spawn_write(struct tty_struct *tty, const u8 *buf,
				 size_t count)
{
	return mktty_spawn_send(buf, count);
}

static unsigned int mktty_spawn_write_room(struct tty_struct *tty)
{
	return MKTTY_MAX_DATA;
}

static const struct tty_operations mktty_spawn_ops = {
	.open		= mktty_spawn_open,
	.close		= mktty_spawn_close,
	.hangup		= mktty_spawn_hangup,
	.write		= mktty_spawn_write,
	.write_room	= mktty_spawn_write_room,
};

static void mktty_spawn_ipi_handler(struct mk_ipi_data *data,
				    struct mk_instance *from, void *ctx)
{
	const struct mktty_message *msg = (const void *)data->buffer;
	struct tty_struct *tty;
	int len;

	len = mktty_msg_len(data, MKTTY_MSG_INPUT);
	if (len < 0)
		return;

	/* Input nobody has the tty open for would pile up in the port */
	tty = tty_port_tty_get(&mktty_spawn_port);
	if (!tty)
		return;

	tty_insert_flip_string(&mktty_spawn_port, msg->data, len);
	tty_flip_buffer_push(&mktty_spawn_port);
	tty_kref_put(tty);
}

static void mktty_spawn_console_write(struct console *con, const char *s,
				      unsigned int count)
{
	mktty_spawn_send(s, count);
}

static struct tty_driver *mktty_spawn_console_device(struct console *con,
						     int *index)
{
	*index = 0;
	return mktty_spawn_driver;
}

static struct console mktty_spawn_console = {
	.name	= "ttyMK",
	.write	= mktty_spawn_console_write,
	.device	= mktty_spawn_console_device,
	.flags	= CON_PRINTBUFFER,
	.index	= 0,
};

/*
 * The host record is restored at early_initcall, so this cannot be a
 * console_initcall. Being an early_initcall too still puts it ahead of
 * smp_init(), and the link order (kernel/ before drivers/) after the restore.
 */
static int __init mktty_spawn_console_init(void)
{
	if (mk_parent())
		register_console(&mktty_spawn_console);
	return 0;
}
early_initcall(mktty_spawn_console_init);

static int __init mktty_spawn_init(void)
{
	struct mk_ipi_handler *handler;
	struct tty_driver *driver;
	int ret;

	driver = tty_alloc_driver(1, TTY_DRIVER_RESET_TERMIOS |
				     TTY_DRIVER_REAL_RAW);
	if (IS_ERR(driver))
		return PTR_ERR(driver);

	driver->driver_name = "mktty";
	/* udev has systemd track tty[a-zA-Z]* devices, which a getty needs */
	driver->name = "ttyMK";
	driver->type = TTY_DRIVER_TYPE_CONSOLE;
	driver->init_termios = tty_std_termios;
	driver->init_termios.c_cflag = B115200 | CS8 | CREAD | HUPCL | CLOCAL;
	tty_set_operations(driver, &mktty_spawn_ops);

	tty_port_init(&mktty_spawn_port);
	mktty_spawn_port.ops = &mktty_spawn_port_ops;
	tty_port_link_device(&mktty_spawn_port, driver, 0);

	handler = multikernel_register_handler(mktty_spawn_ipi_handler, NULL,
					       MKTTY_IPI_TYPE);
	if (!handler) {
		ret = -ENOMEM;
		goto err_port;
	}

	ret = tty_register_driver(driver);
	if (ret)
		goto err_handler;

	mktty_spawn_driver = driver;
	return 0;

err_handler:
	multikernel_unregister_handler(handler);
err_port:
	tty_port_destroy(&mktty_spawn_port);
	tty_driver_kref_put(driver);
	return ret;
}

static int __init mktty_init(void)
{
	return mk_parent() ? mktty_spawn_init() : mktty_host_init();
}
device_initcall(mktty_init);
