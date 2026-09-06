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
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/virtio_net.h>
#include <linux/multikernel.h>
#include <linux/multikernel_vring.h>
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

struct mk_vnet {
	struct net_device *ndev;
	struct mk_virtio_hdev *hdev;
	struct napi_struct napi;
	struct mk_vring rx;		/* MK_VNET_RXQ: host writes */
	struct mk_vring tx;		/* MK_VNET_TXQ: host reads */
	spinlock_t rx_lock;		/* host transmit into the spawn's RX ring */
	u32 max_frame;			/* longest frame the spawn may transmit */
};

static u64 mk_vnet_negotiated(struct mk_vnet *vn)
{
	return READ_ONCE(vn->hdev->entry->driver_features);
}

static u32 mk_vnet_fill(const struct mk_vring_chain *c, u32 off,
			const struct sk_buff *skb, u32 done)
{
	u32 i, start = done, len = skb->len;

	for (i = c->nread; i < c->nsegs && done < len; i++) {
		const struct mk_vring_seg *s = &c->segs[i];
		u32 n;

		if (off >= s->len) {
			off -= s->len;
			continue;
		}
		n = min(s->len - off, len - done);
		skb_copy_bits(skb, done, s->va + off, n);
		done += n;
		off = 0;
	}
	return done - start;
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
	struct mk_vring_chain c;
	u32 done = 0, nbufs = 0, len = skb->len;
	int ret;

	do {
		u32 off = 0, n;

		ret = mk_vring_next(&vn->rx, &c);
		if (ret <= 0) {
			ret = ret ? ret : -ENOSPC;
			goto unget;
		}
		nbufs++;
		if (!hdr) {
			if (c.nread == c.nsegs || c.segs[c.nread].len < MK_VNET_HDR_LEN) {
				mk_vring_add_used(&vn->rx, c.head, 0);
				ret = -EINVAL;
				goto unget;
			}
			hdr = c.segs[c.nread].va;
			hdr->hdr = *h;
			off = MK_VNET_HDR_LEN;
		}
		n = mk_vnet_fill(&c, off, skb, done);
		mk_vring_add_used(&vn->rx, c.head, off + n);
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
	mk_vring_unget(&vn->rx, nbufs);
	return ret;
}

static void mk_vnet_rx_done(struct mk_vnet *vn)
{
	mk_vring_publish_used(&vn->rx);
	if (mk_vring_need_call(&vn->rx))
		mk_virtio_hdev_call(vn->hdev, MK_VNET_RXQ);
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
	if (!vn->rx.num) {
		spin_unlock(&vn->rx_lock);
		goto drop;
	}
	ret = mk_vnet_push(vn, &hdr, skb);
	if (ret == -ENOSPC) {
		/* Out of buffers: wait for the driver's refill kick, unless it beat us */
		netif_stop_queue(ndev);
		if (!mk_vring_enable_kick(&vn->rx)) {
			spin_unlock(&vn->rx_lock);
			return NETDEV_TX_BUSY;
		}
		netif_start_queue(ndev);
		ret = mk_vnet_push(vn, &hdr, skb);
	}
	mk_vnet_rx_done(vn);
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

static void mk_vnet_receive(struct mk_vnet *vn, struct sk_buff *skb,
			    const struct virtio_net_hdr *hdr)
{
	/* The header's checksum offsets count from the Ethernet header */
	if (virtio_net_hdr_to_skb(skb, hdr, true)) {
		vn->ndev->stats.rx_frame_errors++;
		kfree_skb(skb);
		return;
	}
	skb->protocol = eth_type_trans(skb, vn->ndev);
	napi_gro_receive(&vn->napi, skb);
}

/*
 * A frame from the spawn's TX ring: linear, or for a segmented one the
 * headers in the skb head and the payload in pages
 */
static struct sk_buff *mk_vnet_pull_skb(struct mk_vnet *vn, const struct mk_vring_chain *c,
					u32 len)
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
	mk_vring_copy_from(c, MK_VNET_HDR_LEN, skb_put(skb, headlen), headlen);

	for (i = 0; i < skb_shinfo(skb)->nr_frags; i++) {
		const skb_frag_t *frag = &skb_shinfo(skb)->frags[i];

		mk_vring_copy_from(c, off, skb_frag_address(frag), skb_frag_size(frag));
		off += skb_frag_size(frag);
	}
	skb->data_len = len - headlen;
	skb->len = len;
	return skb;
}

static bool mk_vnet_poll_one(struct mk_vnet *vn, const struct mk_vring_chain *c)
{
	struct net_device *ndev = vn->ndev;
	struct virtio_net_hdr_mrg_rxbuf hdr;
	struct sk_buff *skb;
	u32 len;

	if (c->len < MK_VNET_HDR_LEN + ETH_HLEN || c->len > MK_VNET_HDR_LEN + vn->max_frame) {
		ndev->stats.rx_length_errors++;
		return false;
	}
	len = c->len - MK_VNET_HDR_LEN;
	mk_vring_copy_from(c, 0, &hdr, MK_VNET_HDR_LEN);
	dev_sw_netstats_rx_add(ndev, len);

	skb = mk_vnet_pull_skb(vn, c, len);
	if (skb)
		mk_vnet_receive(vn, skb, &hdr.hdr);
	else
		ndev->stats.rx_dropped++;
	return true;
}

static int mk_vnet_poll(struct napi_struct *napi, int budget)
{
	struct mk_vnet *vn = container_of(napi, struct mk_vnet, napi);
	int done = 0;

	while (done < budget) {
		struct mk_vring_chain c;

		if (mk_vring_next(&vn->tx, &c) <= 0)
			break;
		mk_vring_add_used(&vn->tx, c.head, 0);
		if (mk_vnet_poll_one(vn, &c))
			done++;
	}

	mk_vring_publish_used(&vn->tx);
	if (mk_vring_need_call(&vn->tx))
		mk_virtio_hdev_call(vn->hdev, MK_VNET_TXQ);

	if (done < budget && napi_complete_done(napi, done)) {
		if (mk_vring_enable_kick(&vn->tx))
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

	unregister_netdev(vn->ndev);
	free_netdev(vn->ndev);
	hdev->priv = NULL;
}

static int mk_vnet_start(struct mk_virtio_hdev *hdev)
{
	struct mk_vnet *vn = hdev->priv;
	int ret;

	ret = mk_vring_init(&vn->rx, hdev, MK_VNET_RXQ);
	if (ret)
		return ret;
	ret = mk_vring_init(&vn->tx, hdev, MK_VNET_TXQ);
	if (ret) {
		mk_vring_cleanup(&vn->rx);
		return ret;
	}

	vn->max_frame = mk_vnet_negotiated(vn) & (BIT_ULL(VIRTIO_NET_F_HOST_TSO4) |
						  BIT_ULL(VIRTIO_NET_F_HOST_TSO6)) ?
			GSO_LEGACY_MAX_SIZE + ETH_HLEN : ETH_FRAME_LEN;
	rtnl_lock();
	netdev_update_features(vn->ndev);
	rtnl_unlock();
	napi_enable(&vn->napi);
	netif_carrier_on(vn->ndev);
	netif_wake_queue(vn->ndev);
	/* Level-triggered: the driver may have queued before we started */
	napi_schedule(&vn->napi);
	return 0;
}

static void mk_vnet_stop(struct mk_virtio_hdev *hdev)
{
	struct mk_vnet *vn = hdev->priv;
	struct mk_vring rx;

	netif_carrier_off(vn->ndev);
	netif_stop_queue(vn->ndev);
	napi_disable(&vn->napi);
	/* The ring's mapping goes with it, which cannot be done under the lock */
	spin_lock_bh(&vn->rx_lock);
	rx = vn->rx;
	memset(&vn->rx, 0, sizeof(vn->rx));
	spin_unlock_bh(&vn->rx_lock);
	mk_vring_cleanup(&rx);
	mk_vring_cleanup(&vn->tx);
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
	return mk_virtio_register_backend(&mk_vnet_backend);
}
module_init(mk_vnet_init);

static void __exit mk_vnet_exit(void)
{
	mk_virtio_unregister_backend(&mk_vnet_backend);
}
module_exit(mk_vnet_exit);

MODULE_DESCRIPTION("virtio-net backend for multikernel spawns");
MODULE_LICENSE("GPL");
