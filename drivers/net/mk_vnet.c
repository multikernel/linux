// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 Multikernel Technologies, Inc. All rights reserved
 *
 * virtio-net backend for multikernel spawns. Each net entry in an
 * instance's device table becomes a host netdev peered with the spawn's
 * eth0 the way a veth pair is: host transmit writes into the spawn's RX
 * ring, the spawn's transmits arrive through NAPI.
 */
#include <linux/etherdevice.h>
#include <linux/icmp.h>
#include <linux/icmpv6.h>
#include <linux/inetdevice.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/virtio_net.h>
#include <linux/multikernel.h>
#include <linux/vringh.h>
#include <net/addrconf.h>
#include <net/inet6_hashtables.h>
#include <net/inet_hashtables.h>
#include <net/ip6_route.h>
#include <net/ndisc.h>
#include <net/route.h>
#include <net/rtnetlink.h>
#include <net/udp.h>
#include <uapi/linux/multikernel_virtio.h>

#define MK_VNET_RXQ	0	/* the spawn's receive queue, host writes */
#define MK_VNET_TXQ	1	/* the spawn's transmit queue, host reads */
#define MK_VNET_HDR_LEN	sizeof(struct virtio_net_hdr_mrg_rxbuf)

/* Bytes of a segmented frame kept in the skb head; the rest goes to page frags */
#define MK_VNET_HEADLEN	256

#define MK_VNET_FEATURES (BIT_ULL(VIRTIO_F_VERSION_1) |		\
			  BIT_ULL(VIRTIO_RING_F_INDIRECT_DESC) |	\
			  BIT_ULL(VIRTIO_RING_F_EVENT_IDX) |		\
			  BIT_ULL(VIRTIO_NET_F_MAC) |			\
			  BIT_ULL(VIRTIO_NET_F_MRG_RXBUF) |		\
			  BIT_ULL(VIRTIO_NET_F_CSUM) |			\
			  BIT_ULL(VIRTIO_NET_F_HOST_TSO4) |		\
			  BIT_ULL(VIRTIO_NET_F_HOST_TSO6) |		\
			  BIT_ULL(VIRTIO_NET_F_GUEST_CSUM) |		\
			  BIT_ULL(VIRTIO_NET_F_GUEST_TSO4) |		\
			  BIT_ULL(VIRTIO_NET_F_GUEST_TSO6))

/* A virtqueue of the spawn, reached in its memory */
struct mk_vnet_queue {
	struct vringh vrh;
	struct mk_virtio_vring ring;
	struct mk_instance *instance;
	struct vringh_kiov iov;		/* the chain at hand */
	struct kvec *kvec;
	struct vring_used_elem *used;	/* completed, not yet published */
	unsigned int nused;
	bool broken;
};

struct mk_vnet {
	struct net_device *ndev;
	struct mk_virtio_hdev *hdev;
	struct napi_struct napi;
	bool started;			/* the rings are held; under rx_lock */
	struct mk_vnet_queue rx;	/* MK_VNET_RXQ: host writes */
	struct mk_vnet_queue tx;	/* MK_VNET_TXQ: host reads */
	spinlock_t rx_lock;		/* host transmit into the spawn's RX ring */
	u32 max_frame;			/* longest frame the spawn may transmit */
	bool live;			/* the spawn's driver runs the device */
	bool drain;			/* new connections go to the spawn */
	u8 peer_mac[ETH_ALEN];
	struct net_device __rcu *lower;	/* steered from, set under RTNL */
	netdevice_tracker lower_tracker;
};

static struct rtnl_link_ops mk_vnet_link_ops;

static u64 mk_vnet_negotiated(struct mk_vnet *vn)
{
	return READ_ONCE(vn->hdev->entry->driver_features);
}

static bool mk_vnet_getrange(struct vringh *vrh, u64 addr,
			     struct vringh_range *range)
{
	struct mk_vnet_queue *q = container_of(vrh, struct mk_vnet_queue, vrh);

	return mk_grant_range(q->instance, addr, range);
}

/*
 * 1 with the next chain in @q->iov, its readable or its writable part,
 * 0 when the driver has posted nothing, negative once the ring is broken
 */
static int mk_vnet_next(struct mk_vnet_queue *q, bool writable, u16 *head)
{
	int ret;

	if (q->broken)
		return -EIO;
	ret = vringh_getdesc_kern_range(&q->vrh, writable ? NULL : &q->iov,
					writable ? &q->iov : NULL, head,
					mk_vnet_getrange, GFP_ATOMIC);
	/* vringh trusts the driver not to post more chains than the ring holds */
	if (ret > 0 && q->nused == q->vrh.vring.num)
		ret = -EINVAL;
	if (ret < 0) {
		pr_warn_ratelimited("mk_vnet: bad descriptor chain, ring broken\n");
		q->broken = true;
	}
	return ret;
}

static void mk_vnet_add_used(struct mk_vnet_queue *q, u16 head, u32 len)
{
	q->used[q->nused].id = cpu_to_vringh32(&q->vrh, head);
	q->used[q->nused].len = cpu_to_vringh32(&q->vrh, len);
	q->nused++;
}

/* Give back the last @n chains taken, each with a used entry */
static void mk_vnet_unget(struct mk_vnet_queue *q, unsigned int n)
{
	q->vrh.last_avail_idx -= n;
	q->nused -= n;
}

/* Publish the used entries in one go, and call the driver if it wants */
static void mk_vnet_complete(struct mk_vnet *vn, struct mk_vnet_queue *q,
			     unsigned int queue)
{
	if (!q->nused)
		return;
	vringh_complete_multi_kern(&q->vrh, q->used, q->nused);
	q->nused = 0;
	if (vringh_need_notify_kern(&q->vrh) > 0)
		mk_virtio_hdev_call(vn->hdev, queue);
}

static u32 mk_vnet_fill(const struct vringh_kiov *iov, u32 off,
			const struct sk_buff *skb, u32 done)
{
	u32 i, start = done, len = skb->len;

	for (i = 0; i < iov->used && done < len; i++) {
		const struct kvec *s = &iov->iov[i];
		u32 n;

		if (off >= s->iov_len) {
			off -= s->iov_len;
			continue;
		}
		n = min(s->iov_len - off, len - done);
		skb_copy_bits(skb, done, s->iov_base + off, n);
		done += n;
		off = 0;
	}
	return done - start;
}

/* Read from byte @off of a chain's readable part */
static void mk_vnet_copy_from(const struct vringh_kiov *iov, u32 off,
			      void *dst, u32 len)
{
	u32 i, done = 0;

	for (i = 0; i < iov->used && done < len; i++) {
		const struct kvec *s = &iov->iov[i];
		u32 n;

		if (off >= s->iov_len) {
			off -= s->iov_len;
			continue;
		}
		n = min(s->iov_len - off, len - done);
		memcpy(dst + done, s->iov_base + off, n);
		done += n;
		off = 0;
	}
}

/*
 * Write one frame into the buffers the driver posted, as many as it
 * takes: mergeable receive buffers. The caller holds rx_lock. -ENOSPC
 * leaves the ring as it was so the frame can be retried after a refill.
 */
static int mk_vnet_push(struct mk_vnet *vn, const struct virtio_net_hdr *h,
			const struct sk_buff *skb)
{
	struct virtio_net_hdr_mrg_rxbuf *hdr = NULL;
	struct vringh_kiov *iov = &vn->rx.iov;
	u32 done = 0, nbufs = 0, len = skb->len;
	u16 head;
	int ret;

	do {
		u32 off = 0, n;

		ret = mk_vnet_next(&vn->rx, true, &head);
		if (ret <= 0) {
			ret = ret ? ret : -ENOSPC;
			goto unget;
		}
		nbufs++;
		if (!hdr) {
			if (!iov->used || iov->iov[0].iov_len < MK_VNET_HDR_LEN) {
				mk_vnet_add_used(&vn->rx, head, 0);
				ret = -EINVAL;
				goto unget;
			}
			hdr = iov->iov[0].iov_base;
			hdr->hdr = *h;
			off = MK_VNET_HDR_LEN;
		}
		n = mk_vnet_fill(iov, off, skb, done);
		mk_vnet_add_used(&vn->rx, head, off + n);
		/* A buffer that holds nothing would loop forever on a driver's bad chain */
		if (!n && done < len && off != MK_VNET_HDR_LEN) {
			ret = -EINVAL;
			goto unget;
		}
		done += n;
	} while (done < len);

	hdr->num_buffers = cpu_to_le16(nbufs);
	return 0;
unget:
	mk_vnet_unget(&vn->rx, nbufs);
	return ret;
}

static netdev_tx_t mk_vnet_xmit(struct sk_buff *skb, struct net_device *ndev)
{
	struct mk_vnet *vn = netdev_priv(ndev);
	struct virtio_net_hdr hdr;
	int ret;

	if (virtio_net_hdr_from_skb(skb, &hdr, true, false, 0))
		goto drop;

	spin_lock(&vn->rx_lock);
	/* Stopped, with a frame that was already past the queue's own stop */
	if (!vn->started) {
		spin_unlock(&vn->rx_lock);
		goto drop;
	}
	ret = mk_vnet_push(vn, &hdr, skb);
	if (ret == -ENOSPC) {
		/* Out of buffers: wait for the driver's refill kick, unless it beat us */
		netif_stop_queue(ndev);
		if (vringh_notify_enable_kern(&vn->rx.vrh)) {
			spin_unlock(&vn->rx_lock);
			return NETDEV_TX_BUSY;
		}
		netif_start_queue(ndev);
		ret = mk_vnet_push(vn, &hdr, skb);
	}
	mk_vnet_complete(vn, &vn->rx, MK_VNET_RXQ);
	spin_unlock(&vn->rx_lock);
	if (ret)
		goto drop;

	dev_sw_netstats_tx_add(ndev, 1, skb->len);
	dev_consume_skb_any(skb);
	return NETDEV_TX_OK;
drop:
	ndev->stats.tx_dropped++;
	dev_kfree_skb_any(skb);
	return NETDEV_TX_OK;
}

/*
 * Steering: the host and the spawn share the lower device's addresses. A
 * packet for them goes to the spawn when the host has no socket for it,
 * and the spawn's packets leave through the lower device without entering
 * the host's stack. Lookups run under RCU, in the lower device's receive
 * path or the NAPI poll. While draining, only the host's connections keep
 * their packets: its listeners and unconnected UDP sockets count for
 * nothing, so that the spawn takes everything new.
 */

/*
 * Drops the TIME_WAIT socket a SYN reopens, as the host does when it takes
 * the SYN itself: when the spawn takes it, the rest of the connection is
 * the spawn's too.
 */
static bool mk_vnet_put(struct sock *tw, bool host)
{
	if (!tw)
		return host;
	if (host)
		sock_gen_put(tw);
	else
		inet_twsk_deschedule_put(inet_twsk(tw));
	return host;
}

/*
 * @syn: a SYN without ACK, which may reopen a tuple left in TIME_WAIT. A
 * listener answers only that: any other segment its socket does not own
 * is the spawn's, whose connections a host listener must not reset.
 */
static bool mk_vnet_host_owns4(struct net *net, u8 proto, __be32 saddr, __be16 sport,
			       __be32 daddr, __be16 dport, bool syn, bool drain, int dif)
{
	struct sock *sk;

	switch (proto) {
	case IPPROTO_TCP:
		sk = __inet_lookup_established(net, saddr, sport, daddr, ntohs(dport), dif, 0);
		if (sk && (sk->sk_state != TCP_TIME_WAIT || !syn)) {
			sock_gen_put(sk);
			return true;
		}
		if (syn && !drain &&
		    __inet_lookup_listener(net, NULL, 0, saddr, sport, daddr, ntohs(dport), dif, 0))
			return mk_vnet_put(sk, true);
		return mk_vnet_put(sk, false);
	case IPPROTO_UDP:
		sk = __udp4_lib_lookup(net, saddr, sport, daddr, dport, dif, 0,
				       net->ipv4.udp_table, NULL);
		return sk && (!drain || sk->sk_state == TCP_ESTABLISHED);
	}
	return true;
}

/* An ICMP error belongs to whoever sent the packet it quotes */
static bool mk_vnet_host_owns_icmp4(struct net *net, struct sk_buff *skb,
				    unsigned int off, bool drain, int dif)
{
	const struct iphdr *iph;
	const __be16 *ports;
	unsigned int l4;

	if (!pskb_may_pull(skb, off + sizeof(struct icmphdr) + sizeof(*iph)))
		return true;
	if (!icmp_is_err(((struct icmphdr *)(skb->data + off))->type))
		return true;
	off += sizeof(struct icmphdr);
	iph = (const struct iphdr *)(skb->data + off);
	if (iph->ihl < 5 || ip_is_fragment(iph))
		return true;
	l4 = off + iph->ihl * 4;
	if (!pskb_may_pull(skb, l4 + 2 * sizeof(__be16)))
		return true;
	iph = (const struct iphdr *)(skb->data + off);
	ports = (const __be16 *)(skb->data + l4);
	return mk_vnet_host_owns4(net, iph->protocol, iph->daddr, ports[1],
				  iph->saddr, ports[0], false, drain, dif);
}

static bool mk_vnet_host_owns_ipv4(struct net *net, struct sk_buff *skb, bool drain, int dif)
{
	const struct iphdr *iph;
	const struct tcphdr *th;
	const struct udphdr *uh;
	unsigned int off;

	if (!pskb_may_pull(skb, sizeof(*iph)))
		return true;
	iph = ip_hdr(skb);
	if (iph->version != 4 || iph->ihl < 5 || ip_is_fragment(iph))
		return true;
	if (__ip_dev_find(net, iph->daddr, false) != skb->dev)
		return true;
	off = iph->ihl * 4;

	switch (iph->protocol) {
	case IPPROTO_TCP:
		if (!pskb_may_pull(skb, off + sizeof(*th)))
			return true;
		iph = ip_hdr(skb);
		th = (const struct tcphdr *)(skb->data + off);
		return mk_vnet_host_owns4(net, IPPROTO_TCP, iph->saddr, th->source,
					  iph->daddr, th->dest, th->syn && !th->ack, drain, dif);
	case IPPROTO_UDP:
		if (!pskb_may_pull(skb, off + sizeof(*uh)))
			return true;
		iph = ip_hdr(skb);
		uh = (const struct udphdr *)(skb->data + off);
		return mk_vnet_host_owns4(net, IPPROTO_UDP, iph->saddr, uh->source,
					  iph->daddr, uh->dest, false, drain, dif);
	case IPPROTO_ICMP:
		return mk_vnet_host_owns_icmp4(net, skb, off, drain, dif);
	}
	return true;
}

#if IS_ENABLED(CONFIG_IPV6)
static bool mk_vnet_host_owns6(struct net *net, u8 proto, const struct in6_addr *saddr,
			       __be16 sport, const struct in6_addr *daddr, __be16 dport,
			       bool syn, bool drain, int dif)
{
	struct sock *sk;

	switch (proto) {
	case IPPROTO_TCP:
		sk = __inet6_lookup_established(net, saddr, sport, daddr, ntohs(dport), dif, 0);
		if (sk && (sk->sk_state != TCP_TIME_WAIT || !syn)) {
			sock_gen_put(sk);
			return true;
		}
		if (syn && !drain &&
		    inet6_lookup_listener(net, NULL, 0, saddr, sport, daddr, ntohs(dport), dif, 0))
			return mk_vnet_put(sk, true);
		return mk_vnet_put(sk, false);
	case IPPROTO_UDP:
		sk = __udp6_lib_lookup(net, saddr, sport, daddr, dport, dif, 0,
				       net->ipv4.udp_table, NULL);
		return sk && (!drain || sk->sk_state == TCP_ESTABLISHED);
	}
	return true;
}

/* The upper-layer protocol and its offset, or -1 in a fragment */
static int mk_vnet_l4_6(struct sk_buff *skb, unsigned int off, u8 *proto)
{
	const struct ipv6hdr *ip6h = (const struct ipv6hdr *)(skb->data + off);
	__be16 frag_off;
	int l4;

	*proto = ip6h->nexthdr;
	l4 = ipv6_skip_exthdr(skb, off + sizeof(*ip6h), proto, &frag_off);
	if (l4 < 0 || frag_off)
		return -1;
	return l4;
}

static bool mk_vnet_host_owns_icmp6(struct net *net, struct sk_buff *skb,
				    unsigned int off, bool drain, int dif)
{
	const struct ipv6hdr *ip6h;
	const __be16 *ports;
	u8 proto;
	int l4;

	if (!pskb_may_pull(skb, off + sizeof(struct icmp6hdr) + sizeof(*ip6h)))
		return true;
	if (!icmpv6_is_err(((struct icmp6hdr *)(skb->data + off))->icmp6_type))
		return true;
	off += sizeof(struct icmp6hdr);
	l4 = mk_vnet_l4_6(skb, off, &proto);
	if (l4 < 0 || !pskb_may_pull(skb, l4 + 2 * sizeof(__be16)))
		return true;
	ip6h = (const struct ipv6hdr *)(skb->data + off);
	ports = (const __be16 *)(skb->data + l4);
	return mk_vnet_host_owns6(net, proto, &ip6h->daddr, ports[1],
				  &ip6h->saddr, ports[0], false, drain, dif);
}

static bool mk_vnet_host_owns_ipv6(struct net *net, struct sk_buff *skb, bool drain, int dif)
{
	const struct ipv6hdr *ip6h;
	const struct tcphdr *th;
	const struct udphdr *uh;
	u8 proto;
	int off;

	if (!pskb_may_pull(skb, sizeof(*ip6h)))
		return true;
	ip6h = ipv6_hdr(skb);
	if (ip6h->version != 6 || !ipv6_chk_addr(net, &ip6h->daddr, skb->dev, 1))
		return true;
	off = mk_vnet_l4_6(skb, 0, &proto);
	if (off < 0)
		return true;

	switch (proto) {
	case IPPROTO_TCP:
		if (!pskb_may_pull(skb, off + sizeof(*th)))
			return true;
		ip6h = ipv6_hdr(skb);
		th = (const struct tcphdr *)(skb->data + off);
		return mk_vnet_host_owns6(net, IPPROTO_TCP, &ip6h->saddr, th->source,
					  &ip6h->daddr, th->dest, th->syn && !th->ack, drain, dif);
	case IPPROTO_UDP:
		if (!pskb_may_pull(skb, off + sizeof(*uh)))
			return true;
		ip6h = ipv6_hdr(skb);
		uh = (const struct udphdr *)(skb->data + off);
		return mk_vnet_host_owns6(net, IPPROTO_UDP, &ip6h->saddr, uh->source,
					  &ip6h->daddr, uh->dest, false, drain, dif);
	case IPPROTO_ICMPV6:
		return mk_vnet_host_owns_icmp6(net, skb, off, drain, dif);
	}
	return true;
}
#endif

static bool mk_vnet_host_owns(struct sk_buff *skb, bool drain)
{
	struct net *net = dev_net(skb->dev);
	int dif = skb->dev->ifindex;

	switch (skb->protocol) {
	case htons(ETH_P_IP):
		return mk_vnet_host_owns_ipv4(net, skb, drain, dif);
#if IS_ENABLED(CONFIG_IPV6)
	case htons(ETH_P_IPV6):
		return mk_vnet_host_owns_ipv6(net, skb, drain, dif);
#endif
	}
	return true;
}

static void mk_vnet_steer(struct mk_vnet *vn, struct sk_buff *skb)
{
	skb_push(skb, ETH_HLEN);
	skb_reset_mac_header(skb);
	if (skb_ensure_writable(skb, ETH_HLEN)) {
		dev_core_stats_rx_dropped_inc(skb->dev);
		kfree_skb(skb);
		return;
	}
	ether_addr_copy(eth_hdr(skb)->h_dest, vn->peer_mac);
	skb_forward_csum(skb);
	skb->dev = vn->ndev;
	dev_queue_xmit(skb);
}

static rx_handler_result_t mk_vnet_handle_frame(struct sk_buff **pskb)
{
	struct sk_buff *skb = *pskb;
	struct mk_vnet *vn = rcu_dereference(skb->dev->rx_handler_data);

	/* A stopped or downed link leaves every packet to the host */
	if (!READ_ONCE(vn->live) || !netif_running(vn->ndev) ||
	    skb->pkt_type != PACKET_HOST)
		return RX_HANDLER_PASS;

	skb = skb_share_check(skb, GFP_ATOMIC);
	if (!skb)
		return RX_HANDLER_CONSUMED;
	*pskb = skb;

	if (mk_vnet_host_owns(skb, READ_ONCE(vn->drain)))
		return RX_HANDLER_PASS;
	mk_vnet_steer(vn, skb);
	return RX_HANDLER_CONSUMED;
}

/* The spawn speaks only from the addresses it shares */
static int mk_vnet_route4(struct net_device *lower, struct sk_buff *skb)
{
	struct net *net = dev_net(lower);
	const struct iphdr *iph;
	struct neighbour *neigh;
	bool is_v6gw = false;
	struct flowi4 fl4;
	struct rtable *rt;

	if (!pskb_may_pull(skb, sizeof(*iph)))
		return -EINVAL;
	iph = ip_hdr(skb);
	if (iph->version != 4 || iph->ihl < 5)
		return -EINVAL;
	if (__ip_dev_find(net, iph->saddr, false) != lower)
		return -EPERM;

	memset(&fl4, 0, sizeof(fl4));
	fl4.flowi4_oif = lower->ifindex;
	fl4.flowi4_dscp = ip4h_dscp(iph);
	fl4.flowi4_proto = iph->protocol;
	fl4.daddr = iph->daddr;
	fl4.saddr = iph->saddr;
	rt = ip_route_output_key(net, &fl4);
	if (IS_ERR(rt))
		return PTR_ERR(rt);
	skb_dst_set(skb, &rt->dst);
	if (rt->dst.dev != lower || rt->rt_type != RTN_UNICAST)
		return -ENETUNREACH;

	skb->dev = lower;
	if (skb_cow_head(skb, LL_RESERVED_SPACE(lower)))
		return -ENOMEM;
	neigh = ip_neigh_for_gw(rt, skb, &is_v6gw);
	if (IS_ERR(neigh))
		return PTR_ERR(neigh);
	neigh_output(neigh, skb, is_v6gw);
	return 0;
}

#if IS_ENABLED(CONFIG_IPV6)
static int mk_vnet_route6(struct net_device *lower, struct sk_buff *skb)
{
	struct net *net = dev_net(lower);
	const struct ipv6hdr *ip6h;
	const struct in6_addr *nexthop;
	struct neighbour *neigh;
	struct dst_entry *dst;
	struct flowi6 fl6;

	if (!pskb_may_pull(skb, sizeof(*ip6h)))
		return -EINVAL;
	ip6h = ipv6_hdr(skb);
	if (ip6h->version != 6)
		return -EINVAL;
	if (!ipv6_chk_addr(net, &ip6h->saddr, lower, 1))
		return -EPERM;

	memset(&fl6, 0, sizeof(fl6));
	fl6.flowi6_oif = lower->ifindex;
	fl6.flowi6_proto = ip6h->nexthdr;
	fl6.flowlabel = ip6_flowinfo(ip6h);
	fl6.daddr = ip6h->daddr;
	fl6.saddr = ip6h->saddr;
	dst = ip6_route_output(net, NULL, &fl6);
	skb_dst_set(skb, dst);
	if (dst->error)
		return dst->error;
	if (dst->dev != lower)
		return -ENETUNREACH;

	skb->dev = lower;
	if (skb_cow_head(skb, LL_RESERVED_SPACE(lower)))
		return -ENOMEM;
	nexthop = rt6_nexthop(dst_rt6_info(dst), &ipv6_hdr(skb)->daddr);
	neigh = __ipv6_neigh_lookup_noref(lower, nexthop);
	if (!neigh)
		neigh = __neigh_create(&nd_tbl, nexthop, lower, false);
	if (IS_ERR(neigh))
		return PTR_ERR(neigh);
	neigh_output(neigh, skb, false);
	return 0;
}
#endif

static void mk_vnet_route(struct mk_vnet *vn, struct net_device *lower, struct sk_buff *skb)
{
	int ret = -EPROTONOSUPPORT;

	skb_reset_network_header(skb);
	switch (skb->protocol) {
	case htons(ETH_P_IP):
		ret = mk_vnet_route4(lower, skb);
		break;
#if IS_ENABLED(CONFIG_IPV6)
	case htons(ETH_P_IPV6):
		ret = mk_vnet_route6(lower, skb);
		break;
#endif
	}
	if (ret) {
		vn->ndev->stats.rx_dropped++;
		kfree_skb(skb);
	}
}

static void mk_vnet_receive(struct mk_vnet *vn, struct sk_buff *skb,
			    const struct virtio_net_hdr *hdr)
{
	struct net_device *lower;

	/* The header's checksum offsets count from the Ethernet header */
	if (virtio_net_hdr_to_skb(skb, hdr, true)) {
		vn->ndev->stats.rx_frame_errors++;
		kfree_skb(skb);
		return;
	}
	skb->protocol = eth_type_trans(skb, vn->ndev);

	rcu_read_lock();
	lower = rcu_dereference(vn->lower);
	if (lower)
		mk_vnet_route(vn, lower, skb);
	rcu_read_unlock();
	if (!lower)
		napi_gro_receive(&vn->napi, skb);
}

/*
 * A frame from the spawn's TX ring: linear, or for a segmented one the
 * headers in the skb head and the payload in pages
 */
static struct sk_buff *mk_vnet_pull_skb(struct mk_vnet *vn,
					const struct vringh_kiov *iov, u32 len)
{
	u32 headlen = len > ETH_FRAME_LEN ? MK_VNET_HEADLEN : len;
	u32 off = MK_VNET_HDR_LEN + headlen;
	struct sk_buff *skb;
	int i, err;

	if (len == headlen) {
		skb = napi_alloc_skb(&vn->napi, headlen);
	} else {
		/*
		 * Few large fragments: a device that forwards the frame maps
		 * each of them for DMA.
		 */
		skb = alloc_skb_with_frags(NET_SKB_PAD + NET_IP_ALIGN + headlen, len - headlen,
					   PAGE_ALLOC_COSTLY_ORDER, &err, GFP_ATOMIC);
		if (skb)
			skb_reserve(skb, NET_SKB_PAD + NET_IP_ALIGN);
	}
	if (!skb)
		return NULL;
	mk_vnet_copy_from(iov, MK_VNET_HDR_LEN, skb_put(skb, headlen), headlen);

	for (i = 0; i < skb_shinfo(skb)->nr_frags; i++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];

		mk_vnet_copy_from(iov, off, skb_frag_address(frag), skb_frag_size(frag));
		off += skb_frag_size(frag);
	}
	skb->data_len = len - headlen;
	skb->len = len;
	return skb;
}

static void mk_vnet_poll_one(struct mk_vnet *vn, struct vringh_kiov *iov)
{
	struct net_device *ndev = vn->ndev;
	struct virtio_net_hdr_mrg_rxbuf hdr;
	size_t total = vringh_kiov_length(iov);
	struct sk_buff *skb;
	u32 len;

	if (total < MK_VNET_HDR_LEN + ETH_HLEN || total > MK_VNET_HDR_LEN + vn->max_frame) {
		ndev->stats.rx_length_errors++;
		return;
	}
	len = total - MK_VNET_HDR_LEN;
	mk_vnet_copy_from(iov, 0, &hdr, MK_VNET_HDR_LEN);
	dev_sw_netstats_rx_add(ndev, len);

	skb = mk_vnet_pull_skb(vn, iov, len);
	if (skb)
		mk_vnet_receive(vn, skb, &hdr.hdr);
	else
		ndev->stats.rx_dropped++;
}

static int mk_vnet_poll(struct napi_struct *napi, int budget)
{
	struct mk_vnet *vn = container_of(napi, struct mk_vnet, napi);
	int done = 0;

	while (done < budget) {
		u16 head;

		if (mk_vnet_next(&vn->tx, false, &head) <= 0)
			break;
		mk_vnet_add_used(&vn->tx, head, 0);
		mk_vnet_poll_one(vn, &vn->tx.iov);
		done++;
	}

	mk_vnet_complete(vn, &vn->tx, MK_VNET_TXQ);

	if (done < budget && napi_complete_done(napi, done)) {
		if (!vringh_notify_enable_kern(&vn->tx.vrh))
			napi_schedule(napi);
	}
	return done;
}

/* The host stack may only hand us what the spawn agreed to receive */
static netdev_features_t mk_vnet_fix_features(struct net_device *ndev,
					      netdev_features_t features)
{
	u64 negotiated = mk_vnet_negotiated(netdev_priv(ndev));

	if (!(negotiated & BIT_ULL(VIRTIO_NET_F_GUEST_CSUM)))
		features &= ~NETIF_F_HW_CSUM;
	if (!(negotiated & BIT_ULL(VIRTIO_NET_F_GUEST_TSO4)))
		features &= ~NETIF_F_TSO;
	if (!(negotiated & BIT_ULL(VIRTIO_NET_F_GUEST_TSO6)))
		features &= ~NETIF_F_TSO6;
	return features;
}

static const struct net_device_ops mk_vnet_ops = {
	.ndo_start_xmit = mk_vnet_xmit,
	.ndo_get_stats64 = dev_get_tstats64,
	.ndo_fix_features = mk_vnet_fix_features,
};

static void mk_vnet_detach(struct mk_vnet *vn)
{
	struct net_device *lower = rtnl_dereference(vn->lower);

	if (!lower)
		return;
	netdev_rx_handler_unregister(lower);
	RCU_INIT_POINTER(vn->lower, NULL);
	/* The spawn's packets may still be on their way out through it */
	synchronize_net();
	netdev_put(lower, &vn->lower_tracker);
	netdev_info(vn->ndev, "no longer steering from %s\n", lower->name);
}

static int mk_vnet_attach(struct mk_vnet *vn, struct net_device *lower,
			  struct netlink_ext_ack *extack)
{
	int ret;

	if (lower->type != ARPHRD_ETHER || (lower->flags & IFF_LOOPBACK) ||
	    lower->rtnl_link_ops == &mk_vnet_link_ops) {
		NL_SET_ERR_MSG(extack, "Cannot steer from this device");
		return -EINVAL;
	}
	ret = netdev_rx_handler_register(lower, mk_vnet_handle_frame, vn);
	if (ret) {
		NL_SET_ERR_MSG(extack, "Device already has a receive handler");
		return ret;
	}
	netdev_hold(lower, &vn->lower_tracker, GFP_KERNEL);
	/* Aggregated frames cannot be handed on as they are */
	dev_disable_lro(lower);
	rcu_assign_pointer(vn->lower, lower);
	netdev_info(vn->ndev, "steering from %s\n", lower->name);
	return 0;
}

static const struct nla_policy mk_vnet_policy[IFLA_MK_VNET_MAX + 1] = {
	[IFLA_MK_VNET_LOWER] = { .type = NLA_U32 },
	[IFLA_MK_VNET_DRAIN] = NLA_POLICY_MAX(NLA_U8, 1),
};

static int mk_vnet_changelink(struct net_device *ndev, struct nlattr *tb[],
			      struct nlattr *data[], struct netlink_ext_ack *extack)
{
	struct mk_vnet *vn = netdev_priv(ndev);
	struct net_device *lower = NULL;
	u32 ifindex;

	if (!data)
		return 0;
	if (data[IFLA_MK_VNET_DRAIN])
		WRITE_ONCE(vn->drain, nla_get_u8(data[IFLA_MK_VNET_DRAIN]));
	if (!data[IFLA_MK_VNET_LOWER])
		return 0;
	ifindex = nla_get_u32(data[IFLA_MK_VNET_LOWER]);
	if (ifindex) {
		lower = __dev_get_by_index(dev_net(ndev), ifindex);
		if (!lower) {
			NL_SET_ERR_MSG_ATTR(extack, data[IFLA_MK_VNET_LOWER], "Unknown device");
			return -ENODEV;
		}
	}
	if (lower == rtnl_dereference(vn->lower))
		return 0;
	mk_vnet_detach(vn);
	return lower ? mk_vnet_attach(vn, lower, extack) : 0;
}

static size_t mk_vnet_get_size(const struct net_device *ndev)
{
	return nla_total_size(sizeof(u32)) + nla_total_size(sizeof(u8));
}

static int mk_vnet_fill_info(struct sk_buff *skb, const struct net_device *ndev)
{
	struct mk_vnet *vn = netdev_priv(ndev);
	struct net_device *lower = rtnl_dereference(vn->lower);

	if (nla_put_u32(skb, IFLA_MK_VNET_LOWER, lower ? lower->ifindex : 0))
		return -EMSGSIZE;
	return nla_put_u8(skb, IFLA_MK_VNET_DRAIN, READ_ONCE(vn->drain));
}

/* Without setup or alloc, rtnetlink neither creates nor deletes these devices */
static struct rtnl_link_ops mk_vnet_link_ops = {
	.kind = "mk_vnet",
	.maxtype = IFLA_MK_VNET_MAX,
	.policy = mk_vnet_policy,
	.changelink = mk_vnet_changelink,
	.get_size = mk_vnet_get_size,
	.fill_info = mk_vnet_fill_info,
};

static int mk_vnet_netdev_event(struct notifier_block *nb, unsigned long event, void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);

	if (event == NETDEV_UNREGISTER &&
	    rcu_access_pointer(dev->rx_handler) == mk_vnet_handle_frame)
		mk_vnet_detach(rtnl_dereference(dev->rx_handler_data));
	return NOTIFY_DONE;
}

static struct notifier_block mk_vnet_notifier = {
	.notifier_call = mk_vnet_netdev_event,
};

static int mk_vnet_bind(struct mk_virtio_hdev *hdev)
{
	struct net_device *ndev;
	struct mk_vnet *vn;
	int ret;

	ndev = alloc_etherdev(sizeof(*vn));
	if (!ndev)
		return -ENOMEM;

	snprintf(ndev->name, IFNAMSIZ, "mk-%.9s-%u", hdev->instance->name, hdev->index);
	ndev->netdev_ops = &mk_vnet_ops;
	ndev->rtnl_link_ops = &mk_vnet_link_ops;
	/* The instance and the device it steers from are in this one */
	ndev->netns_immutable = true;
	ndev->max_mtu = ETH_DATA_LEN;
	ndev->pcpu_stat_type = NETDEV_PCPU_STAT_TSTATS;
	ndev->hw_features = NETIF_F_SG | NETIF_F_HW_CSUM | NETIF_F_TSO | NETIF_F_TSO6;
	ndev->features = ndev->hw_features;
	eth_hw_addr_random(ndev);
	memcpy(hdev->entry->config, ndev->dev_addr, ETH_ALEN);

	vn = netdev_priv(ndev);
	vn->ndev = ndev;
	vn->hdev = hdev;
	spin_lock_init(&vn->rx_lock);
	netif_napi_add(ndev, &vn->napi, mk_vnet_poll);
	netif_carrier_off(ndev);

	ret = register_netdev(ndev);
	if (ret) {
		free_netdev(ndev);
		return ret;
	}
	hdev->priv = vn;
	netdev_info(ndev, "serving instance %d (%s)\n", hdev->instance->id,
		    hdev->instance->name);
	return 0;
}

static void mk_vnet_unbind(struct mk_virtio_hdev *hdev)
{
	struct mk_vnet *vn = hdev->priv;

	rtnl_lock();
	mk_vnet_detach(vn);
	rtnl_unlock();
	unregister_netdev(vn->ndev);
	free_netdev(vn->ndev);
	hdev->priv = NULL;
}

static void mk_vnet_queue_cleanup(struct mk_vnet_queue *q)
{
	vringh_kiov_cleanup(&q->iov);
	kfree(q->kvec);
	kfree(q->used);
	mk_virtio_vring_put(&q->ring);
	memset(q, 0, sizeof(*q));
}

static int mk_vnet_queue_init(struct mk_vnet *vn, struct mk_vnet_queue *q,
			      unsigned int queue)
{
	struct vring *vr = &q->ring.vr;
	int ret;

	ret = mk_virtio_vring_get(vn->hdev, queue, &q->ring);
	if (ret)
		return ret;

	q->kvec = kcalloc(vr->num, sizeof(*q->kvec), GFP_KERNEL);
	q->used = kcalloc(vr->num, sizeof(*q->used), GFP_KERNEL);
	if (!q->kvec || !q->used) {
		mk_vnet_queue_cleanup(q);
		return -ENOMEM;
	}
	vringh_init_kern(&q->vrh, mk_vnet_negotiated(vn), vr->num, true,
			 vr->desc, vr->avail, vr->used);
	vringh_kiov_init(&q->iov, q->kvec, vr->num);
	q->instance = vn->hdev->instance;
	q->nused = 0;
	q->broken = false;
	return 0;
}

static int mk_vnet_start(struct mk_virtio_hdev *hdev)
{
	struct mk_vnet *vn = hdev->priv;
	int ret;

	ret = mk_vnet_queue_init(vn, &vn->rx, MK_VNET_RXQ);
	if (ret)
		return ret;
	ret = mk_vnet_queue_init(vn, &vn->tx, MK_VNET_TXQ);
	if (ret) {
		mk_vnet_queue_cleanup(&vn->rx);
		return ret;
	}
	spin_lock_bh(&vn->rx_lock);
	vn->started = true;
	spin_unlock_bh(&vn->rx_lock);

	vn->max_frame = mk_vnet_negotiated(vn) & (BIT_ULL(VIRTIO_NET_F_HOST_TSO4) |
						  BIT_ULL(VIRTIO_NET_F_HOST_TSO6)) ?
			GSO_LEGACY_MAX_SIZE + ETH_HLEN : ETH_FRAME_LEN;
	rtnl_lock();
	netdev_update_features(vn->ndev);
	rtnl_unlock();
	napi_enable(&vn->napi);
	netif_carrier_on(vn->ndev);
	netif_wake_queue(vn->ndev);
	ether_addr_copy(vn->peer_mac, hdev->entry->config);
	WRITE_ONCE(vn->live, true);
	/* Level-triggered: the driver may have queued before we started */
	napi_schedule(&vn->napi);
	return 0;
}

static void mk_vnet_stop(struct mk_virtio_hdev *hdev)
{
	struct mk_vnet *vn = hdev->priv;

	WRITE_ONCE(vn->live, false);
	netif_carrier_off(vn->ndev);
	netif_stop_queue(vn->ndev);
	napi_disable(&vn->napi);
	/* Letting the rings go may sleep, so a transmit is kept off them first */
	spin_lock_bh(&vn->rx_lock);
	vn->started = false;
	spin_unlock_bh(&vn->rx_lock);
	mk_vnet_queue_cleanup(&vn->rx);
	mk_vnet_queue_cleanup(&vn->tx);
}

/* Hardirq */
static void mk_vnet_kick(struct mk_virtio_hdev *hdev, unsigned int queue)
{
	struct mk_vnet *vn = hdev->priv;

	if (queue == MK_VNET_TXQ)
		napi_schedule(&vn->napi);
	else
		netif_wake_queue(vn->ndev);
}

static struct mk_virtio_backend mk_vnet_backend = {
	.device_id = VIRTIO_ID_NET,
	.name = "mk_vnet",
	.features = MK_VNET_FEATURES,
	.bind = mk_vnet_bind,
	.unbind = mk_vnet_unbind,
	.start = mk_vnet_start,
	.stop = mk_vnet_stop,
	.kick = mk_vnet_kick,
};

static int __init mk_vnet_init(void)
{
	int ret;

	ret = rtnl_link_register(&mk_vnet_link_ops);
	if (ret)
		return ret;
	ret = register_netdevice_notifier(&mk_vnet_notifier);
	if (ret)
		goto err_link;
	ret = mk_virtio_register_backend(&mk_vnet_backend);
	if (ret)
		goto err_notifier;
	return 0;

err_notifier:
	unregister_netdevice_notifier(&mk_vnet_notifier);
err_link:
	rtnl_link_unregister(&mk_vnet_link_ops);
	return ret;
}
module_init(mk_vnet_init);

/* The devices go first: rtnetlink cannot delete them for us */
static void __exit mk_vnet_exit(void)
{
	mk_virtio_unregister_backend(&mk_vnet_backend);
	unregister_netdevice_notifier(&mk_vnet_notifier);
	rtnl_link_unregister(&mk_vnet_link_ops);
}
module_exit(mk_vnet_exit);

MODULE_DESCRIPTION("virtio-net backend for multikernel spawns");
MODULE_LICENSE("GPL");
