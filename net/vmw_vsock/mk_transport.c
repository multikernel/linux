// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel transport for vsock
 *
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved.
 *
 * AF_VSOCK stream sockets between the kernels of one machine. A packet is
 * a virtio vsock header and its payload, sent as one multikernel message.
 * A socket uses this transport when SO_VM_SOCKETS_TRANSPORT says so.
 *
 * A CID is an instance ID as this kernel knows it, so its host is 0 and a
 * child is the ID it got here, whatever IDs the sender writes; see
 * mk_msg_handler_t.
 *
 * There is no flow control: a sender is never held back, and what a socket
 * has not read yet is queued without bound.
 */

#define pr_fmt(fmt) "mk_vsock: " fmt

#include <linux/module.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/sizes.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/uio.h>
#include <linux/virtio_vsock.h>
#include <net/af_vsock.h>
#include <net/sock.h>

#define MK_VSOCK_MAX_PKT_SIZE	MK_MSG_MAX_PAYLOAD
#define MK_VSOCK_BUF_SIZE	SZ_64K

static struct vsock_transport mk_transport;

/* What a socket received and has not read yet */
struct mk_vsock_sock {
	struct sk_buff_head rx_queue;
};

static struct mk_vsock_sock *mk_vsock_sk(struct vsock_sock *vsk)
{
	return vsk->trans;
}

static u32 mk_transport_get_local_cid(void)
{
	return mk_self ? mk_self->id : VMADDR_CID_ANY;
}

static int mk_vsock_send(struct virtio_vsock_hdr *hdr, size_t len)
{
	int ret;

	if (len > MK_VSOCK_MAX_PKT_SIZE)
		return -EMSGSIZE;

	ret = mk_send_message(le64_to_cpu(hdr->dst_cid), MK_MSG_NETWORK,
			      MK_NET_VSOCK_PKT, hdr, len);
	return ret < 0 ? ret : 0;
}

static void mk_vsock_hdr_init(struct virtio_vsock_hdr *hdr,
			      struct vsock_sock *vsk, u16 op, u32 flags, u32 len)
{
	*hdr = (struct virtio_vsock_hdr){
		.src_cid = cpu_to_le64(mk_transport_get_local_cid()),
		.dst_cid = cpu_to_le64(vsk->remote_addr.svm_cid),
		.src_port = cpu_to_le32(vsk->local_addr.svm_port),
		.dst_port = cpu_to_le32(vsk->remote_addr.svm_port),
		.len = cpu_to_le32(len),
		.type = cpu_to_le16(VIRTIO_VSOCK_TYPE_STREAM),
		.op = cpu_to_le16(op),
		.flags = cpu_to_le32(flags),
		.buf_alloc = cpu_to_le32(MK_VSOCK_BUF_SIZE),
	};
}

static int mk_vsock_send_ctrl(struct vsock_sock *vsk, u16 op, u32 flags)
{
	struct virtio_vsock_hdr hdr;

	mk_vsock_hdr_init(&hdr, vsk, op, flags, 0);
	return mk_vsock_send(&hdr, sizeof(hdr));
}

static void mk_vsock_send_rst(const struct virtio_vsock_hdr *to)
{
	struct virtio_vsock_hdr hdr = {
		.src_cid = to->dst_cid,
		.dst_cid = to->src_cid,
		.src_port = to->dst_port,
		.dst_port = to->src_port,
		.type = to->type,
		.op = cpu_to_le16(VIRTIO_VSOCK_OP_RST),
	};

	if (le16_to_cpu(to->op) != VIRTIO_VSOCK_OP_RST)
		mk_vsock_send(&hdr, sizeof(hdr));
}

static int mk_transport_init(struct vsock_sock *vsk, struct vsock_sock *psk)
{
	struct mk_vsock_sock *mk_vsk;

	mk_vsk = kzalloc_obj(*mk_vsk, GFP_KERNEL);
	if (!mk_vsk)
		return -ENOMEM;

	skb_queue_head_init(&mk_vsk->rx_queue);
	vsk->trans = mk_vsk;
	return 0;
}

static void mk_transport_destruct(struct vsock_sock *vsk)
{
	struct mk_vsock_sock *mk_vsk = mk_vsock_sk(vsk);

	if (!mk_vsk)
		return;

	skb_queue_purge(&mk_vsk->rx_queue);
	kfree(mk_vsk);
	vsk->trans = NULL;
}

static void mk_transport_release(struct vsock_sock *vsk)
{
	if (vsk->sk.sk_state == TCP_ESTABLISHED)
		mk_vsock_send_ctrl(vsk, VIRTIO_VSOCK_OP_SHUTDOWN,
				   VIRTIO_VSOCK_SHUTDOWN_RCV |
				   VIRTIO_VSOCK_SHUTDOWN_SEND);
	/*
	 * With a transport assigned, af_vsock leaves unhashing to us; a
	 * socket left in the tables pins its port and itself forever.
	 */
	vsock_remove_sock(vsk);
}

static int mk_transport_connect(struct vsock_sock *vsk)
{
	vsk->local_addr.svm_cid = mk_transport_get_local_cid();
	return mk_vsock_send_ctrl(vsk, VIRTIO_VSOCK_OP_REQUEST, 0);
}

static int mk_transport_shutdown(struct vsock_sock *vsk, int mode)
{
	return mk_vsock_send_ctrl(vsk, VIRTIO_VSOCK_OP_SHUTDOWN, mode);
}

static ssize_t mk_transport_stream_enqueue(struct vsock_sock *vsk,
					   struct msghdr *msg, size_t len)
{
	struct virtio_vsock_hdr *hdr;
	int ret;

	len = min(len, MK_VSOCK_MAX_PKT_SIZE - sizeof(*hdr));
	hdr = kmalloc(sizeof(*hdr) + len, GFP_KERNEL);
	if (!hdr)
		return -ENOMEM;

	mk_vsock_hdr_init(hdr, vsk, VIRTIO_VSOCK_OP_RW, 0, len);
	if (copy_from_iter_full(hdr + 1, len, &msg->msg_iter))
		ret = mk_vsock_send(hdr, sizeof(*hdr) + len);
	else
		ret = -EFAULT;
	kfree(hdr);
	/*
	 * A competing stream may have taken the last slot after the space
	 * check. Rewind the iterator and let af_vsock check space again; its
	 * existing wait loop handles blocking, signals and timeouts.
	 */
	if (ret == -ENOSPC) {
		iov_iter_revert(&msg->msg_iter, len);
		return 0;
	}
	return ret ? ret : len;
}

/* The socket lock makes this the only reader, so the packet can go back */
static ssize_t mk_transport_stream_dequeue(struct vsock_sock *vsk,
					   struct msghdr *msg, size_t len,
					   int flags)
{
	struct sk_buff_head *queue = &mk_vsock_sk(vsk)->rx_queue;
	struct sk_buff *skb = skb_dequeue(queue);
	size_t off, left;
	int err;

	if (!skb)
		return -EAGAIN;

	off = VIRTIO_VSOCK_SKB_CB(skb)->offset;
	left = le32_to_cpu(virtio_vsock_hdr(skb)->len) - off;
	len = min(len, left);

	err = skb_copy_datagram_msg(skb, sizeof(struct virtio_vsock_hdr) + off,
				    msg, len);
	if (err || (flags & MSG_PEEK) || len < left) {
		if (!err && !(flags & MSG_PEEK))
			VIRTIO_VSOCK_SKB_CB(skb)->offset = off + len;
		skb_queue_head(queue, skb);
	} else {
		consume_skb(skb);
	}
	return err ? err : len;
}

static s64 mk_transport_stream_has_data(struct vsock_sock *vsk)
{
	struct sk_buff_head *queue = &mk_vsock_sk(vsk)->rx_queue;
	struct sk_buff *skb;
	s64 data = 0;

	spin_lock_bh(&queue->lock);
	skb_queue_walk(queue, skb)
		data += le32_to_cpu(virtio_vsock_hdr(skb)->len) -
			VIRTIO_VSOCK_SKB_CB(skb)->offset;
	spin_unlock_bh(&queue->lock);

	return data;
}

static s64 mk_transport_stream_has_space(struct vsock_sock *vsk)
{
	struct mk_instance *peer;
	struct mk_ipi_ring *ring;
	unsigned int head, tail, used, free_slots;
	s64 space = 0;

	peer = mk_instance_find(vsk->remote_addr.svm_cid);
	if (!peer)
		return 0;

	ring = READ_ONCE(peer->chan.tx);
	if (ring) {
		head = atomic_read(&ring->head);
		tail = atomic_read(&ring->tail);
		used = (head - tail) & (MK_IPI_RING_SIZE - 1);
		free_slots = MK_IPI_RING_SIZE - 1 - used;
		space = free_slots *
			(MK_VSOCK_MAX_PKT_SIZE - sizeof(struct virtio_vsock_hdr));
	}

	mk_instance_put(peer);
	return space;
}

static u64 mk_transport_stream_rcvhiwat(struct vsock_sock *vsk)
{
	return sk_vsock(vsk)->sk_rcvbuf;
}

static bool mk_transport_stream_is_active(struct vsock_sock *vsk)
{
	return true;
}

static bool mk_transport_stream_allow(struct vsock_sock *vsk, u32 cid, u32 port)
{
	return true;
}

static int mk_transport_notify_poll_in(struct vsock_sock *vsk, size_t target,
				       bool *data_ready_now)
{
	*data_ready_now = mk_transport_stream_has_data(vsk) > 0;
	return 0;
}

static int mk_transport_notify_poll_out(struct vsock_sock *vsk, size_t target,
					bool *space_avail_now)
{
	*space_avail_now = mk_transport_stream_has_space(vsk) > 0;
	return 0;
}

static void mk_transport_wake_writer(struct sock *sk)
{
	sk->sk_write_space(sk);
}

static void mk_transport_write_space_work(struct work_struct *work)
{
	vsock_for_each_connected_socket(&mk_transport, mk_transport_wake_writer);
}

static DECLARE_WORK(mk_vsock_write_space_work,
		    mk_transport_write_space_work);

static int mk_vsock_ring_space_available(struct notifier_block *nb,
					 unsigned long action, void *data)
{
	schedule_work(&mk_vsock_write_space_work);
	return NOTIFY_OK;
}

static struct notifier_block mk_vsock_ring_space_nb = {
	.notifier_call = mk_vsock_ring_space_available,
};

static int mk_transport_notify_recv(struct vsock_sock *vsk, size_t target,
				    struct vsock_transport_recv_notify_data *data)
{
	return 0;
}

static int mk_transport_notify_recv_post_dequeue(struct vsock_sock *vsk,
						 size_t target, ssize_t copied, bool data_read,
						 struct vsock_transport_recv_notify_data *data)
{
	return 0;
}

static int mk_transport_notify_send(struct vsock_sock *vsk,
				    struct vsock_transport_send_notify_data *data)
{
	return 0;
}

static int mk_transport_notify_send_post_enqueue(struct vsock_sock *vsk, ssize_t written,
						 struct vsock_transport_send_notify_data *data)
{
	return 0;
}

static struct vsock_transport mk_transport = {
	.module				= THIS_MODULE,

	.get_local_cid			= mk_transport_get_local_cid,

	.init				= mk_transport_init,
	.destruct			= mk_transport_destruct,
	.release			= mk_transport_release,
	.connect			= mk_transport_connect,
	.shutdown			= mk_transport_shutdown,

	.stream_dequeue			= mk_transport_stream_dequeue,
	.stream_enqueue			= mk_transport_stream_enqueue,
	.stream_has_data		= mk_transport_stream_has_data,
	.stream_has_space		= mk_transport_stream_has_space,
	.stream_rcvhiwat		= mk_transport_stream_rcvhiwat,
	.stream_is_active		= mk_transport_stream_is_active,
	.stream_allow			= mk_transport_stream_allow,

	.notify_poll_in			= mk_transport_notify_poll_in,
	.notify_poll_out		= mk_transport_notify_poll_out,
	.notify_recv_init		= mk_transport_notify_recv,
	.notify_recv_pre_block		= mk_transport_notify_recv,
	.notify_recv_pre_dequeue	= mk_transport_notify_recv,
	.notify_recv_post_dequeue	= mk_transport_notify_recv_post_dequeue,
	.notify_send_init		= mk_transport_notify_send,
	.notify_send_pre_block		= mk_transport_notify_send,
	.notify_send_pre_enqueue	= mk_transport_notify_send,
	.notify_send_post_enqueue	= mk_transport_notify_send_post_enqueue,
};

static void mk_vsock_reset_sock(struct sock *sk)
{
	sk->sk_state = TCP_CLOSE;
	sk->sk_err = ECONNRESET;
	sk_error_report(sk);
}

static int mk_vsock_rx_request(struct sock *sk, const struct virtio_vsock_hdr *hdr)
{
	struct vsock_sock *vchild;
	struct sock *child;
	int ret;

	if (sk->sk_state != TCP_LISTEN || sk_acceptq_is_full(sk) ||
	    sk->sk_shutdown == SHUTDOWN_MASK)
		return -ECONNREFUSED;

	child = vsock_create_connected(sk);
	if (!child)
		return -ENOMEM;

	lock_sock_nested(child, SINGLE_DEPTH_NESTING);
	child->sk_state = TCP_ESTABLISHED;
	vchild = vsock_sk(child);
	vsock_addr_init(&vchild->local_addr, le64_to_cpu(hdr->dst_cid),
			le32_to_cpu(hdr->dst_port));
	vsock_addr_init(&vchild->remote_addr, le64_to_cpu(hdr->src_cid),
			le32_to_cpu(hdr->src_port));

	ret = try_module_get(mk_transport.module) ? 0 : -ENODEV;
	if (!ret) {
		ret = mk_transport_init(vchild, vsock_sk(sk));
		if (ret)
			module_put(mk_transport.module);
	}
	if (ret) {
		release_sock(child);
		sock_put(child);
		return ret;
	}
	vchild->transport = &mk_transport;
	vchild->transport_type = VSOCK_TRANSPORT_MULTIKERNEL;

	vsock_insert_connected(vchild);
	vsock_enqueue_accept(sk, child);
	sk_acceptq_added(sk);
	mk_vsock_send_ctrl(vchild, VIRTIO_VSOCK_OP_RESPONSE, 0);
	release_sock(child);

	sk->sk_data_ready(sk);
	return 0;
}

static void mk_vsock_rx_pkt(struct sk_buff *skb)
{
	struct virtio_vsock_hdr *hdr = virtio_vsock_hdr(skb);
	u16 op = le16_to_cpu(hdr->op);
	struct sockaddr_vm src, dst;
	struct vsock_sock *vsk;
	struct sock *sk;

	vsock_addr_init(&src, le64_to_cpu(hdr->src_cid), le32_to_cpu(hdr->src_port));
	vsock_addr_init(&dst, le64_to_cpu(hdr->dst_cid), le32_to_cpu(hdr->dst_port));

	/*
	 * A socket still connecting is only bound, so the answer to its
	 * request comes this way. A listener takes nothing but requests,
	 * though: anything else belongs to a connection that is gone, and a
	 * late RST taken by the listener would close it for good.
	 */
	sk = vsock_find_connected_socket(&src, &dst);
	if (!sk)
		sk = vsock_find_bound_socket(&dst);
	if (!sk || (sk->sk_state == TCP_LISTEN && op != VIRTIO_VSOCK_OP_REQUEST)) {
		mk_vsock_send_rst(hdr);
		goto out;
	}

	vsk = vsock_sk(sk);
	lock_sock(sk);

	switch (op) {
	case VIRTIO_VSOCK_OP_RW:
		VIRTIO_VSOCK_SKB_CB(skb)->offset = 0;
		skb_queue_tail(&mk_vsock_sk(vsk)->rx_queue, skb);
		skb = NULL;
		vsock_data_ready(sk);
		break;

	case VIRTIO_VSOCK_OP_REQUEST:
		/*
		 * A peer that reuses its port can get the answer meant for the
		 * connect() it gave up on, and so be connected already when its
		 * own request lands here. Drop the request, as virtio vsock does:
		 * a reset would close the peer and leave its connection here open
		 * for good.
		 */
		if (sk->sk_state != TCP_ESTABLISHED && mk_vsock_rx_request(sk, hdr))
			mk_vsock_send_rst(hdr);
		break;

	case VIRTIO_VSOCK_OP_RESPONSE:
		/*
		 * A connect() that gave up leaves its socket bound but closed.
		 * Reset the late answer, as virtio vsock does, or the peer keeps
		 * a connection nobody will ever use or close.
		 */
		if (sk->sk_state != TCP_SYN_SENT) {
			mk_vsock_send_rst(hdr);
			break;
		}
		sk->sk_state = TCP_ESTABLISHED;
		vsock_insert_connected(vsk);
		sk->sk_state_change(sk);
		break;

	case VIRTIO_VSOCK_OP_SHUTDOWN:
		vsk->peer_shutdown = SHUTDOWN_MASK;
		sk->sk_state_change(sk);
		break;

	case VIRTIO_VSOCK_OP_RST:
		mk_vsock_reset_sock(sk);
		break;
	}

	release_sock(sk);
out:
	if (sk)
		sock_put(sk);
	kfree_skb(skb);
}

static void mk_vsock_msg_handler(struct mk_instance *from, u32 msg_type, u32 subtype,
				 u64 seq, void *payload, u32 payload_len, void *ctx)
{
	struct virtio_vsock_hdr *hdr;
	struct sk_buff *skb;

	if (subtype != MK_NET_VSOCK_PKT || payload_len < sizeof(*hdr))
		return;

	skb = alloc_skb(payload_len, GFP_KERNEL);
	if (!skb)
		return;
	skb_put_data(skb, payload, payload_len);

	hdr = virtio_vsock_hdr(skb);
	if (le32_to_cpu(hdr->len) != payload_len - sizeof(*hdr)) {
		kfree_skb(skb);
		return;
	}

	/*
	 * The sender wrote its own CIDs, which are the IDs its own host
	 * gave it and this one. Answers must go back by the IDs this
	 * kernel knows them by.
	 */
	hdr->src_cid = cpu_to_le64(from->id);
	hdr->dst_cid = cpu_to_le64(mk_transport_get_local_cid());

	mk_vsock_rx_pkt(skb);
}

static DEFINE_MUTEX(mk_vsock_stop_lock);
static u32 mk_vsock_stopped_cid;

static void mk_vsock_reset_stopped(struct sock *sk)
{
	if (vsock_sk(sk)->remote_addr.svm_cid == mk_vsock_stopped_cid)
		mk_vsock_reset_sock(sk);
}

/*
 * A kernel that stopped sends no RST or SHUTDOWN for its connections, so
 * a reader here would wait on them for good.
 */
static int mk_vsock_instance_stopped(struct notifier_block *nb,
				     unsigned long action, void *data)
{
	struct mk_instance *instance = data;

	/* A late RESPONSE must not connect a socket after the reset */
	mk_message_flush(instance);

	mutex_lock(&mk_vsock_stop_lock);
	mk_vsock_stopped_cid = instance->id;
	vsock_for_each_connected_socket(&mk_transport, mk_vsock_reset_stopped);
	mutex_unlock(&mk_vsock_stop_lock);

	return NOTIFY_OK;
}

static struct notifier_block mk_vsock_stop_nb = {
	.notifier_call = mk_vsock_instance_stopped,
};

static int __init mk_vsock_transport_init(void)
{
	int ret;

	ret = mk_register_msg_worker(MK_MSG_NETWORK, NULL, mk_vsock_msg_handler,
				     NULL);
	if (ret < 0)
		return ret;

	ret = vsock_core_register(&mk_transport, VSOCK_TRANSPORT_F_MULTIKERNEL);
	if (ret < 0)
		goto err_handler;

	ret = mk_register_ring_space_notifier(&mk_vsock_ring_space_nb);
	if (ret < 0)
		goto err_transport;

	mk_register_stop_notifier(&mk_vsock_stop_nb);
	return 0;

err_transport:
	vsock_core_unregister(&mk_transport);
err_handler:
	mk_unregister_msg_handler(MK_MSG_NETWORK, mk_vsock_msg_handler);
	return ret;
}

static void __exit mk_vsock_transport_exit(void)
{
	mk_unregister_stop_notifier(&mk_vsock_stop_nb);
	mk_unregister_ring_space_notifier(&mk_vsock_ring_space_nb);
	cancel_work_sync(&mk_vsock_write_space_work);
	vsock_core_unregister(&mk_transport);
	mk_unregister_msg_handler(MK_MSG_NETWORK, mk_vsock_msg_handler);
}

module_init(mk_vsock_transport_init);
module_exit(mk_vsock_transport_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Cong Wang <cwang@multikernel.io>");
MODULE_DESCRIPTION("Multikernel transport for vsock");
MODULE_ALIAS_NETPROTO(PF_VSOCK);
