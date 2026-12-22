// SPDX-License-Identifier: GPL-2.0-only
/*
 * Multikernel transport for vsock
 *
 * Copyright (C) 2025 Multikernel Technologies, Inc. All rights reserved.
 *
 * AF_VSOCK stream sockets between the kernels of one machine. The sockets
 * are those of virtio vsock, with its flow control; this carries their
 * packets as multikernel messages, a header and its payload in each.
 * A socket uses this transport when SO_VM_SOCKETS_TRANSPORT says so.
 *
 * A CID is an instance ID as this kernel knows it, so its host is 0 and a
 * child is the ID it got here, whatever IDs the sender writes; see
 * mk_msg_handler_t.
 */

#define pr_fmt(fmt) "mk_vsock: " fmt

#include <linux/module.h>
#include <linux/multikernel.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/virtio_vsock.h>
#include <linux/workqueue.h>
#include <linux/xarray.h>
#include <net/af_vsock.h>
#include <net/sock.h>

#define MK_VSOCK_MAX_DATA	(MK_MSG_MAX_PAYLOAD - sizeof(struct virtio_vsock_hdr))

/*
 * The packets to one CID. Their worker is all that waits for room in the
 * ring; a socket waits only for its peer to read. Kept until the module
 * goes, as an ID is used again.
 */
struct mk_vsock_peer {
	u32 cid;
	struct sk_buff_head queue;
	struct work_struct work;
	u8 msg[MK_MSG_MAX_PAYLOAD];
};

static DEFINE_XARRAY(mk_vsock_peers);
static struct workqueue_struct *mk_vsock_wq;

static u32 mk_transport_get_local_cid(void)
{
	return mk_self ? mk_self->id : VMADDR_CID_ANY;
}

/* A packet can be larger than a message */
static int mk_vsock_send_skb(struct mk_vsock_peer *peer, struct sk_buff *skb)
{
	struct virtio_vsock_hdr *hdr = (struct virtio_vsock_hdr *)peer->msg;
	u32 off = 0, len;
	int ret;

	*hdr = *virtio_vsock_hdr(skb);
	do {
		len = min_t(u32, skb->len - off, MK_VSOCK_MAX_DATA);
		hdr->len = cpu_to_le32(len);
		ret = skb_copy_bits(skb, off, hdr + 1, len);
		if (!ret)
			ret = mk_send_message_wait(peer->cid, MK_MSG_NETWORK,
						   MK_NET_VSOCK_PKT, peer->msg,
						   sizeof(*hdr) + len);
		off += len;
	} while (!ret && off < skb->len);
	return ret;
}

static void mk_vsock_send_work(struct work_struct *work)
{
	struct mk_vsock_peer *peer = container_of(work, struct mk_vsock_peer, work);
	struct sk_buff *skb;

	while ((skb = virtio_vsock_skb_dequeue(&peer->queue))) {
		virtio_transport_deliver_tap_pkt(skb);
		/* It fails only if the peer is gone, which resets its sockets */
		mk_vsock_send_skb(peer, skb);
		virtio_transport_consume_skb_sent(skb, true);
	}
}

static struct mk_vsock_peer *mk_vsock_peer_get(u32 cid)
{
	static DEFINE_MUTEX(lock);
	struct mk_vsock_peer *peer = xa_load(&mk_vsock_peers, cid);

	if (peer)
		return peer;

	guard(mutex)(&lock);
	peer = xa_load(&mk_vsock_peers, cid);
	if (peer)
		return peer;

	peer = kzalloc_obj(*peer, GFP_KERNEL);
	if (!peer)
		return NULL;
	peer->cid = cid;
	skb_queue_head_init(&peer->queue);
	INIT_WORK(&peer->work, mk_vsock_send_work);
	if (xa_err(xa_store(&mk_vsock_peers, cid, peer, GFP_KERNEL))) {
		kfree(peer);
		return NULL;
	}
	return peer;
}

static int mk_vsock_send_pkt(struct sk_buff *skb, struct net *net)
{
	u32 cid = le64_to_cpu(virtio_vsock_hdr(skb)->dst_cid);
	struct mk_vsock_peer *peer;
	int len = skb->len;
	int ret;

	ret = mk_instance_reachable(cid);
	if (ret)
		goto free;
	peer = mk_vsock_peer_get(cid);
	if (!peer) {
		ret = -ENOMEM;
		goto free;
	}

	virtio_vsock_skb_queue_tail(&peer->queue, skb);
	queue_work(mk_vsock_wq, &peer->work);
	return len;

free:
	kfree_skb(skb);
	return ret;
}

static int mk_transport_cancel_pkt(struct vsock_sock *vsk)
{
	struct mk_vsock_peer *peer = xa_load(&mk_vsock_peers,
					     vsk->remote_addr.svm_cid);

	if (peer)
		virtio_transport_purge_skbs(vsk, &peer->queue);
	return 0;
}

static bool mk_transport_stream_allow(struct vsock_sock *vsk, u32 cid, u32 port)
{
	return vsock_net_mode_global(vsk);
}

static struct virtio_transport mk_transport = {
	.transport = {
		.module				= THIS_MODULE,

		.get_local_cid			= mk_transport_get_local_cid,

		.init				= virtio_transport_do_socket_init,
		.destruct			= virtio_transport_destruct,
		.release			= virtio_transport_release,
		.connect			= virtio_transport_connect,
		.shutdown			= virtio_transport_shutdown,
		.cancel_pkt			= mk_transport_cancel_pkt,

		.stream_dequeue			= virtio_transport_stream_dequeue,
		.stream_enqueue			= virtio_transport_stream_enqueue,
		.stream_has_data		= virtio_transport_stream_has_data,
		.stream_has_space		= virtio_transport_stream_has_space,
		.stream_rcvhiwat		= virtio_transport_stream_rcvhiwat,
		.stream_is_active		= virtio_transport_stream_is_active,
		.stream_allow			= mk_transport_stream_allow,

		.notify_poll_in			= virtio_transport_notify_poll_in,
		.notify_poll_out		= virtio_transport_notify_poll_out,
		.notify_recv_init		= virtio_transport_notify_recv_init,
		.notify_recv_pre_block		= virtio_transport_notify_recv_pre_block,
		.notify_recv_pre_dequeue	= virtio_transport_notify_recv_pre_dequeue,
		.notify_recv_post_dequeue	= virtio_transport_notify_recv_post_dequeue,
		.notify_send_init		= virtio_transport_notify_send_init,
		.notify_send_pre_block		= virtio_transport_notify_send_pre_block,
		.notify_send_pre_enqueue	= virtio_transport_notify_send_pre_enqueue,
		.notify_send_post_enqueue	= virtio_transport_notify_send_post_enqueue,
		.notify_buffer_size		= virtio_transport_notify_buffer_size,
		.notify_set_rcvlowat		= virtio_transport_notify_set_rcvlowat,

		.unsent_bytes			= virtio_transport_unsent_bytes,
		.read_skb			= virtio_transport_read_skb,
	},

	.send_pkt = mk_vsock_send_pkt,
};

static void mk_vsock_msg_handler(struct mk_instance *from, u32 msg_type, u32 subtype,
				 u64 seq, void *payload, u32 payload_len, void *ctx)
{
	struct virtio_vsock_hdr *hdr = payload;
	struct sk_buff *skb;
	u32 len;

	if (subtype != MK_NET_VSOCK_PKT || payload_len < sizeof(*hdr))
		return;
	len = payload_len - sizeof(*hdr);
	if (le32_to_cpu(hdr->len) != len)
		return;

	skb = virtio_vsock_alloc_linear_skb(payload_len, GFP_KERNEL);
	if (!skb)
		return;
	memcpy(virtio_vsock_hdr(skb), hdr, sizeof(*hdr));
	skb_put_data(skb, hdr + 1, len);

	/*
	 * The sender wrote its own CIDs, which are the IDs its own host
	 * gave it and this one. Answers must go back by the IDs this
	 * kernel knows them by.
	 */
	hdr = virtio_vsock_hdr(skb);
	hdr->src_cid = cpu_to_le64(from->id);
	hdr->dst_cid = cpu_to_le64(mk_transport_get_local_cid());

	virtio_transport_deliver_tap_pkt(skb);
	virtio_transport_recv_pkt(&mk_transport, skb, NULL);
}

static DEFINE_MUTEX(mk_vsock_stop_lock);
static u32 mk_vsock_stopped_cid;

static void mk_vsock_reset_stopped(struct sock *sk)
{
	if (vsock_sk(sk)->remote_addr.svm_cid != mk_vsock_stopped_cid)
		return;
	sk->sk_state = TCP_CLOSE;
	sk->sk_err = ECONNRESET;
	sk_error_report(sk);
}

/*
 * A kernel that stopped sends no RST or SHUTDOWN for its connections, so
 * a reader here would wait on them for good.
 */
static int mk_vsock_instance_stopped(struct notifier_block *nb,
				     unsigned long action, void *data)
{
	struct mk_instance *instance = data;
	struct mk_vsock_peer *peer = xa_load(&mk_vsock_peers, instance->id);

	/* A late RESPONSE must not connect a socket after the reset */
	mk_message_flush(instance);

	mutex_lock(&mk_vsock_stop_lock);
	mk_vsock_stopped_cid = instance->id;
	vsock_for_each_connected_socket(&mk_transport.transport,
					mk_vsock_reset_stopped);
	mutex_unlock(&mk_vsock_stop_lock);

	/* What is queued must not reach the next kernel with this ID */
	if (peer)
		flush_work(&peer->work);

	return NOTIFY_OK;
}

static struct notifier_block mk_vsock_stop_nb = {
	.notifier_call = mk_vsock_instance_stopped,
};

static void mk_vsock_free_peers(void)
{
	struct mk_vsock_peer *peer;
	unsigned long cid;

	/* Runs what is queued first */
	destroy_workqueue(mk_vsock_wq);
	xa_for_each(&mk_vsock_peers, cid, peer)
		kfree(peer);
	xa_destroy(&mk_vsock_peers);
}

static int __init mk_vsock_transport_init(void)
{
	int ret;

	mk_vsock_wq = alloc_workqueue("mk_vsock", WQ_UNBOUND, 0);
	if (!mk_vsock_wq)
		return -ENOMEM;

	ret = mk_register_msg_worker(MK_MSG_NETWORK, NULL, mk_vsock_msg_handler,
				     NULL);
	if (ret < 0)
		goto err_peers;

	ret = vsock_core_register(&mk_transport.transport,
				  VSOCK_TRANSPORT_F_MULTIKERNEL);
	if (ret < 0)
		goto err_handler;

	mk_register_stop_notifier(&mk_vsock_stop_nb);
	return 0;

err_handler:
	mk_unregister_msg_handler(MK_MSG_NETWORK, mk_vsock_msg_handler);
err_peers:
	mk_vsock_free_peers();
	return ret;
}

static void __exit mk_vsock_transport_exit(void)
{
	mk_unregister_stop_notifier(&mk_vsock_stop_nb);
	vsock_core_unregister(&mk_transport.transport);
	mk_unregister_msg_handler(MK_MSG_NETWORK, mk_vsock_msg_handler);
	mk_vsock_free_peers();
}

module_init(mk_vsock_transport_init);
module_exit(mk_vsock_transport_exit);

MODULE_LICENSE("GPL");
MODULE_AUTHOR("Cong Wang <cwang@multikernel.io>");
MODULE_DESCRIPTION("Multikernel transport for vsock");
MODULE_ALIAS_NETPROTO(PF_VSOCK);
