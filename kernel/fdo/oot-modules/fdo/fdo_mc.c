// SPDX-License-Identifier: GPL-2.0
/*
 * FDO multicast intake (W3-5 / G6, specs/w3-5-multicast-replicate-spec.md).
 *
 * With fdo.mc_offload=0 nothing here registers. With mc_offload=1 at load time
 * (the default) the module follows, in init_net:
 *   - routed IPv4/IPv6 multicast: ipmr/ip6mr vifs and MFC entries of the
 *     default mroute table through the FIB notifier chain;
 *   - bridged multicast: switchdev PORT_MDB (member port) and HOST_MDB
 *     (copy to CPU) objects;
 *   - link state: NETDEV_UP/DOWN/CHANGE park and restore listeners,
 *     NETDEV_UNREGISTER forgets the port;
 * into the bounded group table of fdo_mc_core.c, and reports admissions,
 * fallback reasons and INV0 SYNCs through the read-only fdo.mc_stats
 * parameter.
 *
 * Hardware stage (routed only, spec D1-D5): a forwarded UDP packet of an
 * installable (S,G) or (*,G) group is seen at NF_INET_POST_ROUTING once per
 * egress vif; the stream becomes one FMAN_PCD_FE_OWNER_MC root (F-355) in
 * the ingress port's routed ehash table, keyed like a unicast UDP flow,
 * whose REPLICATE_PKT chain holds one member per egress. Every member must
 * have been seen accepted by the forward and postrouting chains, so a
 * firewall verdict on one vif is never bypassed. Streams that NAT rewrites
 * or IPsec handles stay in software, and no root exists while init_net has an
 * outbound or forward XFRM policy. A worker under rtnl reconciles every root once
 * a second and on every table change: a shrinking member set swaps the
 * chain (one SYNC); growth, a local (host) member on the ingress, a lost
 * admission or a vanished group deletes the root and the stream relearns
 * in software. Hardware hits are added to the MFC entry's counters, which PIM
 * daemons read to keep a stream alive. Switchdev objects are never claimed;
 * bridged groups have their own roots (fdo_bridge_mc.c).
 */
#include <linux/fsl/dpaa_flow_offload.h>
#include <linux/fsl/fman_pcd.h>
#include <linux/fsl/fman_pcd_mc.h>
#include <linux/hashtable.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/igmp.h>
#include <linux/in6.h>
#include <linux/inetdevice.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/jhash.h>
#include <linux/module.h>
#include <linux/mroute.h>
#include <linux/mroute6.h>
#include <linux/mroute_base.h>
#include <linux/netdevice.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/rtnetlink.h>
#include <linux/spinlock.h>
#include <linux/vmalloc.h>
#include <net/addrconf.h>
#include <net/fib_notifier.h>
#include <net/if_inet6.h>
#include <net/ip.h>
#include <net/ip6_fib.h>
#include <net/ipv6.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/switchdev.h>
#include <net/xfrm.h>

#include "fdo_internal.h"
#include "fdo_mc.h"

static bool fdo_mc_offload = true;
module_param_named(mc_offload, fdo_mc_offload, bool, 0444);
MODULE_PARM_DESC(mc_offload,
		 "W3-5 routed and bridged multicast replication offload (FE-VM REPLICATE_PKT); default on");

bool fdo_mc_enabled(void)
{
	return fdo_mc_offload;
}

struct fdo_mc_vifs {
	s32 ifindex[FDO_MC_MAX_VIFS];
	u8 ok[FDO_MC_MAX_VIFS];
};

/* Notifier callbacks run in process context (the FIB chain under RCU). */
static DEFINE_SPINLOCK(fdo_mc_lock);
static struct fdo_mc_table *fdo_mc_tbl;
static struct fdo_mc_vifs fdo_mc_vif[2];	/* [0] ipmr, [1] ip6mr */
static u32 fdo_mc_events;

/*
 * The MFC entry behind each routed group, held: PIM daemons expire a stream
 * whose entry counts no packets, so the hardware hits are added to it. Under
 * fdo_mc_lock.
 */
static struct mr_mfc *fdo_mc_mfc[FDO_MC_MAX_GROUPS];

static void fdo_mc_mfc_drop(unsigned int i)
{
	if (fdo_mc_mfc[i])
		mr_cache_put(fdo_mc_mfc[i]);
	fdo_mc_mfc[i] = NULL;
}

/* After any change of the table: release the entries of groups that are gone. */
static void fdo_mc_mfc_sweep(void)
{
	unsigned int i;

	for (i = 0; i < FDO_MC_MAX_GROUPS; i++)
		if (!fdo_mc_tbl || !fdo_mc_tbl->g[i].in_use ||
		    fdo_mc_tbl->g[i].key.kind == FDO_MC_L2)
			fdo_mc_mfc_drop(i);
}

static void fdo_mc_mfc_hold(const struct fdo_mc_key *k, struct mr_mfc *c)
{
	int i = fdo_mc_find(fdo_mc_tbl, k);

	if (i < 0 || fdo_mc_mfc[i] == c)
		return;
	fdo_mc_mfc_drop(i);
	/* The registration dump walks the entries under RCU only. */
	if (refcount_inc_not_zero(&c->mfc_un.res.refcount))
		fdo_mc_mfc[i] = c;
}
static bool fdo_mc_nd_on, fdo_mc_sd_on, fdo_mc_fib_on, fdo_mc_nf_on;

/*
 * Hardware roots. Lock order: rtnl -> fdo_mc_hw_mutex -> fdo_mc_lock.
 * The postrouting hook only creates PENDING slots and records seen egresses;
 * everything else, and every FMan call, belongs to the mutex holder.
 */
#define FDO_MC_MAX_ROOTS	256
#define FDO_MC_RETRY		(10 * HZ)
#define FDO_MC_HOLD		(5 * HZ)

enum fdo_mc_rstate {
	FDO_MC_RS_FREE,
	FDO_MC_RS_PENDING,	/* learnt, not yet resolved */
	FDO_MC_RS_INSTALLED,
	FDO_MC_RS_FAILED,	/* refused; relearn after FDO_MC_RETRY */
	FDO_MC_RS_UNSETTLED,	/* delete failed: the key is still ours */
};

/* What admission resolves a root to; compared as a whole, so zeroed first. */
struct fdo_mc_lowered {
	s32 iif;		/* physical ingress */
	u16 vid;		/* ingress VID, 0 untagged */
	u8 port;		/* ingress hw port */
	s32 oif[FDO_MC_MAX_LISTENERS];	/* physical egress per member */
	struct fman_pcd_mc_member m[FDO_MC_MAX_LISTENERS];
};

struct fdo_mc_root {
	struct hlist_node hnode;
	u8 state;
	u8 nseen;
	u8 n;			/* installed members */
	unsigned long when;
	struct fdo_mc_key stream;	/* (S, G, iif), any_src 0 */
	u8 l4[4];
	u8 key[FDO_MC_ROOT_KEY_SIZE];
	u64 token;
	u64 pkts, bytes;	/* hardware hits already added to the MFC */
	s32 seen[FDO_MC_MAX_LISTENERS];
	s32 oif[FDO_MC_MAX_LISTENERS];
	struct fdo_mc_lowered lw;
};

struct fdo_mc_hw {
	unsigned long hold;	/* after a revocation: nothing is learnt before this */
	struct fdo_mc_root r[FDO_MC_MAX_ROOTS];
	DECLARE_HASHTABLE(h, 6);
	u32 installs, updates, deletes, errors, unseen, full, ingress, host;
	unsigned int live;
};

static DEFINE_MUTEX(fdo_mc_hw_mutex);
static struct fdo_mc_hw *fdo_mc_hw;	/* written under mutex + fdo_mc_lock */
static void fdo_mc_hw_work_fn(struct work_struct *w);
static DECLARE_DELAYED_WORK(fdo_mc_hw_work, fdo_mc_hw_work_fn);

/* Caller holds fdo_mc_lock. */
static void fdo_mc_hw_kick(unsigned long delay)
{
	if (fdo_mc_hw)
		fdo_kick_delayed_work(fdo_ctrl_wq, &fdo_mc_hw_work, delay);
}

void fdo_mc_recheck(void)
{
	spin_lock_bh(&fdo_mc_lock);
	fdo_mc_hw_kick(0);
	spin_unlock_bh(&fdo_mc_lock);
}

static struct fdo_mc_vifs *fdo_mc_vifs_of(u8 kind)
{
	return &fdo_mc_vif[kind == FDO_MC_IP6];
}

static bool fdo_mc_dev_ok(struct net_device *dev)
{
	u8 port;

	return dev && !fdo_hw_dev_port(dev, &port);
}

/*
 * The FDO port behind a routed vif: the port itself or one 802.1Q VLAN
 * directly on it, whose link state follows the port. NULL if the record
 * cannot express the vif. Caller holds rtnl or rcu_read_lock().
 */
static struct net_device *fdo_mc_phys(struct net_device *dev, u16 *vid)
{
	*vid = 0;
	if (!dev)
		return NULL;
	if (is_vlan_dev(dev)) {
		const struct vlan_dev_priv *v = vlan_dev_priv(dev);

		if (v->vlan_proto != htons(ETH_P_8021Q) || !v->vlan_id ||
		    (v->flags & (VLAN_FLAG_LOOSE_BINDING |
				 VLAN_FLAG_BRIDGE_BINDING)))
			return NULL;
		*vid = v->vlan_id;
		dev = v->real_dev;
	}
	return fdo_mc_dev_ok(dev) ? dev : NULL;
}

/* ip6mr keeps its default table under the main table's ID, ipmr does not. */
static bool fdo_mc_dflt_table(u8 kind, u32 tb_id)
{
	return tb_id == (kind == FDO_MC_IP6 ? RT6_TABLE_DFLT : RT_TABLE_DEFAULT);
}

/*
 * The operstate alone is not enough: linkwatch updates it after NETDEV_DOWN,
 * and then sends no NETDEV_CHANGE for a port that is administratively down.
 */
static bool fdo_mc_dev_up(const struct net_device *dev)
{
	return netif_running(dev) && netif_oper_up(dev);
}

/* Caller holds rcu_read_lock(). */
static bool fdo_mc_ifindex_down(s32 ifindex, u16 *mtu)
{
	struct net_device *dev = dev_get_by_index_rcu(&init_net, ifindex);

	*mtu = dev ? min_t(unsigned int, READ_ONCE(dev->mtu), U16_MAX) : 0;
	return !dev || !fdo_mc_dev_up(dev);
}

static void fdo_mc_vif_event(u8 kind, unsigned long event,
			     const struct vif_entry_notifier_info *vi)
{
	struct fdo_mc_vifs *v = fdo_mc_vifs_of(kind);
	unsigned short bad = kind == FDO_MC_IP4 ? VIFF_TUNNEL | VIFF_REGISTER :
						  MIFF_REGISTER;
	unsigned int i = vi->vif_index;
	u16 vid;

	if (!fdo_mc_dflt_table(kind, vi->tb_id) || i >= FDO_MC_MAX_VIFS)
		return;
	if (v->ifindex[i])
		fdo_mc_port_remove(fdo_mc_tbl, v->ifindex[i], FDO_MC_KIND_BIT(kind));
	fdo_mc_mfc_sweep();
	v->ifindex[i] = 0;
	v->ok[i] = 0;
	if (event != FIB_EVENT_VIF_ADD || !vi->dev)
		return;
	v->ifindex[i] = vi->dev->ifindex;
	v->ok[i] = !(vi->vif_flags & bad) && fdo_mc_phys(vi->dev, &vid);
}

static void fdo_mc_mfc_event(u8 kind, unsigned long event,
			     const struct mfc_entry_notifier_info *mi)
{
	struct fdo_mc_listener l[FDO_MC_MAX_LISTENERS];
	struct fdo_mc_vifs *v = fdo_mc_vifs_of(kind);
	struct mr_mfc *c = mi->mfc;
	struct fdo_mc_key k = { .kind = kind };
	unsigned int gflags = 0, n, i;
	enum fdo_mc_reason r;
	u16 iif_mtu;

	if (!fdo_mc_dflt_table(kind, mi->tb_id)) {
		if (event != FIB_EVENT_ENTRY_DEL)
			fdo_mc_tbl->refused[FDO_MC_R_MRT_TABLE]++;
		return;
	}
	if (kind == FDO_MC_IP4) {
		const struct mfc_cache *mc = container_of(c, struct mfc_cache, _c);

		memcpy(k.src, &mc->mfc_origin, sizeof(mc->mfc_origin));
		memcpy(k.grp, &mc->mfc_mcastgrp, sizeof(mc->mfc_mcastgrp));
		k.any_src = mc->mfc_origin == htonl(INADDR_ANY);
	} else {
		const struct mfc6_cache *mc = container_of(c, struct mfc6_cache, _c);

		memcpy(k.src, &mc->mf6c_origin, sizeof(mc->mf6c_origin));
		memcpy(k.grp, &mc->mf6c_mcastgrp, sizeof(mc->mf6c_mcastgrp));
		k.any_src = ipv6_addr_any(&mc->mf6c_origin);
	}
	r = fdo_mc_mfc_lower(v->ifindex, v->ok, c->mfc_parent, k.any_src,
			     c->mfc_un.res.ttls, c->mfc_un.res.minvif,
			     c->mfc_un.res.maxvif, l, &n, &k.iif);
	if (event == FIB_EVENT_ENTRY_DEL) {
		if (k.iif || !k.any_src)
			fdo_mc_del(fdo_mc_tbl, &k, NULL);
		fdo_mc_mfc_sweep();
		return;
	}
	/* ipmr changed the parent in place: the old ingress is not reported. */
	if (event == FIB_EVENT_ENTRY_REPLACE && k.any_src &&
	    fdo_mc_find(fdo_mc_tbl, &k) < 0)
		fdo_mc_del_star(fdo_mc_tbl, &k);
	if (r) {
		if (k.iif || !k.any_src)
			fdo_mc_refuse(fdo_mc_tbl, &k, r, NULL);
		else
			fdo_mc_tbl->refused[r]++;
		fdo_mc_mfc_sweep();
		return;
	}
	rcu_read_lock();
	if (fdo_mc_ifindex_down(k.iif, &iif_mtu))
		gflags |= FDO_MC_GF_IIF_DOWN;
	for (i = 0; i < n; i++)
		if (fdo_mc_ifindex_down(l[i].oif, &l[i].mtu))
			l[i].flags |= FDO_MC_LF_DOWN;
	rcu_read_unlock();
	/*
	 * Local membership on the ingress (ip_check_mc_rcu()) is not exported
	 * and changes without an MFC event, so the hardware stage checks it
	 * per root against the ingress membership list instead.
	 */
	fdo_mc_set_mtu(fdo_mc_tbl, &k, l, n, gflags, iif_mtu, NULL);
	fdo_mc_mfc_sweep();
	fdo_mc_mfc_hold(&k, c);
}

static int fdo_mc_fib_event(struct notifier_block *nb, unsigned long event,
			    void *ptr)
{
	struct fib_notifier_info *info = ptr;
	u8 kind;

	if (info->family == RTNL_FAMILY_IPMR)
		kind = FDO_MC_IP4;
	else if (info->family == RTNL_FAMILY_IP6MR)
		kind = FDO_MC_IP6;
	else
		return NOTIFY_DONE;

	spin_lock_bh(&fdo_mc_lock);
	fdo_mc_events++;
	switch (event) {
	case FIB_EVENT_VIF_ADD:
	case FIB_EVENT_VIF_DEL:
		fdo_mc_vif_event(kind, event,
				 container_of(info, struct vif_entry_notifier_info, info));
		break;
	case FIB_EVENT_ENTRY_ADD:
	case FIB_EVENT_ENTRY_REPLACE:
	case FIB_EVENT_ENTRY_DEL:
		fdo_mc_mfc_event(kind, event,
				 container_of(info, struct mfc_entry_notifier_info, info));
		break;
	}
	fdo_mc_hw_kick(0);
	spin_unlock_bh(&fdo_mc_lock);
	return NOTIFY_DONE;
}

/* register_fib_notifier() retries its dump: start the routed state over. */
static void fdo_mc_fib_flush(struct notifier_block *nb)
{
	spin_lock_bh(&fdo_mc_lock);
	fdo_mc_flush(fdo_mc_tbl, FDO_MC_KIND_BIT(FDO_MC_IP4) |
				 FDO_MC_KIND_BIT(FDO_MC_IP6));
	fdo_mc_mfc_sweep();
	memset(fdo_mc_vif, 0, sizeof(fdo_mc_vif));
	fdo_mc_hw_kick(0);
	spin_unlock_bh(&fdo_mc_lock);
}

static struct notifier_block fdo_mc_fib_nb = {
	.notifier_call = fdo_mc_fib_event,
};

/* Deferred switchdev objects are delivered under rtnl. */
static int fdo_mc_sd_event(struct notifier_block *nb, unsigned long event,
			   void *ptr)
{
	struct switchdev_notifier_port_obj_info *oi = ptr;
	struct net_device *dev = switchdev_notifier_info_to_dev(ptr);
	const struct switchdev_obj_port_mdb *mdb;
	struct fdo_mc_key k = { .kind = FDO_MC_L2 };
	struct fdo_mc_listener l = {};
	struct net_device *br;
	bool add = event == SWITCHDEV_PORT_OBJ_ADD;

	if (event != SWITCHDEV_PORT_OBJ_ADD && event != SWITCHDEV_PORT_OBJ_DEL)
		return NOTIFY_DONE;
	if (oi->obj->id != SWITCHDEV_OBJ_ID_PORT_MDB &&
	    oi->obj->id != SWITCHDEV_OBJ_ID_HOST_MDB)
		return NOTIFY_DONE;
	if (!net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;

	mdb = SWITCHDEV_OBJ_PORT_MDB(oi->obj);
	br = oi->obj->id == SWITCHDEV_OBJ_ID_HOST_MDB ? oi->obj->orig_dev :
		netdev_master_upper_dev_get(dev);
	if (!br || !netif_is_bridge_master(br))
		return NOTIFY_DONE;
	k.iif = br->ifindex;
	k.vid = mdb->vid;
	memcpy(k.grp, mdb->addr, ETH_ALEN);
	l.oif = dev->ifindex;
	l.vid = mdb->vid;
	if (!fdo_mc_dev_up(dev))
		l.flags = FDO_MC_LF_DOWN;

	spin_lock_bh(&fdo_mc_lock);
	fdo_mc_events++;
	if (oi->obj->id == SWITCHDEV_OBJ_ID_HOST_MDB)
		fdo_mc_host(fdo_mc_tbl, &k, add, NULL);
	else if (add)
		fdo_mc_join(fdo_mc_tbl, &k, &l, fdo_mc_dev_ok(dev), NULL);
	else
		fdo_mc_leave(fdo_mc_tbl, &k, l.oif, l.vid, NULL);
	spin_unlock_bh(&fdo_mc_lock);
	return NOTIFY_DONE;
}

static struct notifier_block fdo_mc_sd_nb = {
	.notifier_call = fdo_mc_sd_event,
};

static int fdo_mc_nd_event(struct notifier_block *nb, unsigned long event,
			   void *ptr)
{
	struct net_device *dev = netdev_notifier_info_to_dev(ptr);
	unsigned int i, f;

	if (!net_eq(dev_net(dev), &init_net))
		return NOTIFY_DONE;

	spin_lock_bh(&fdo_mc_lock);
	switch (event) {
	case NETDEV_UP:
	case NETDEV_DOWN:
	case NETDEV_CHANGE:
		fdo_mc_port_state(fdo_mc_tbl, dev->ifindex, !fdo_mc_dev_up(dev),
				  FDO_MC_KINDS_ALL);
		break;
	case NETDEV_CHANGEMTU:
		fdo_mc_port_mtu(fdo_mc_tbl, dev->ifindex,
				min_t(unsigned int, dev->mtu, U16_MAX));
		break;
	case NETDEV_UNREGISTER:
		fdo_mc_port_remove(fdo_mc_tbl, dev->ifindex, FDO_MC_KINDS_ALL);
		fdo_mc_mfc_sweep();
		for (f = 0; f < ARRAY_SIZE(fdo_mc_vif); f++)
			for (i = 0; i < FDO_MC_MAX_VIFS; i++)
				if (fdo_mc_vif[f].ifindex[i] == dev->ifindex) {
					fdo_mc_vif[f].ifindex[i] = 0;
					fdo_mc_vif[f].ok[i] = 0;
				}
		break;
	}
	fdo_mc_hw_kick(0);
	spin_unlock_bh(&fdo_mc_lock);
	return NOTIFY_DONE;
}

static struct notifier_block fdo_mc_nd_nb = {
	.notifier_call = fdo_mc_nd_event,
};

/* ---- hardware stage ---------------------------------------------------- */

static u32 fdo_mc_root_hash(const struct fdo_mc_key *k, const u8 *l4)
{
	return jhash(k->src, sizeof(k->src),
		     jhash(k->grp, sizeof(k->grp),
			   jhash(l4, 4, (u32)k->iif ^ k->kind)));
}

/* Caller holds fdo_mc_lock. */
static struct fdo_mc_root *fdo_mc_root_find(const struct fdo_mc_key *k,
					    const u8 *l4)
{
	struct fdo_mc_root *r;

	hash_for_each_possible(fdo_mc_hw->h, r, hnode, fdo_mc_root_hash(k, l4))
		if (r->stream.kind == k->kind && r->stream.iif == k->iif &&
		    !memcmp(r->stream.src, k->src, sizeof(k->src)) &&
		    !memcmp(r->stream.grp, k->grp, sizeof(k->grp)) &&
		    !memcmp(r->l4, l4, 4))
			return r;
	return NULL;
}

/* Caller holds fdo_mc_lock. */
static void fdo_mc_root_seen(struct fdo_mc_root *r, s32 oif)
{
	unsigned int i;

	for (i = 0; i < r->nseen; i++)
		if (r->seen[i] == oif)
			return;
	if (r->nseen < FDO_MC_MAX_LISTENERS)
		r->seen[r->nseen++] = oif;
}

/* Caller holds fdo_mc_hw_mutex and fdo_mc_lock. */
static void fdo_mc_root_free(struct fdo_mc_root *r)
{
	hash_del(&r->hnode);
	memset(r, 0, sizeof(*r));
	fdo_mc_hw->live--;
}

/* Softirq: a stream of an installable group crossed postrouting. */
static void fdo_mc_learn(const struct fdo_mc_key *k, const u8 *l4, s32 oif)
{
	struct fdo_mc_node c[FDO_MC_CHAIN_MAX];
	struct fdo_mc_root *r;
	unsigned int i;
	int idx;

	/* A verdict reached while policy is being revoked proves nothing. */
	if (fdo_flow_policy_admission_fenced())
		return;
	spin_lock_bh(&fdo_mc_lock);
	if (!fdo_mc_hw || !fdo_mc_tbl ||
	    (fdo_mc_hw->hold && time_before(jiffies, fdo_mc_hw->hold)))
		goto out;
	r = fdo_mc_root_find(k, l4);
	if (r) {
		if (r->state == FDO_MC_RS_FAILED &&
		    time_after(jiffies, r->when + FDO_MC_RETRY)) {
			r->state = FDO_MC_RS_PENDING;
			r->nseen = 0;
			fdo_mc_hw_kick(HZ / 10);
		}
		if (r->state == FDO_MC_RS_PENDING)
			fdo_mc_root_seen(r, oif);
		goto out;
	}
	idx = fdo_mc_stream_group(fdo_mc_tbl, k);
	if (idx < 0 || !fdo_mc_chain_build(&fdo_mc_tbl->g[idx], c))
		goto out;
	for (i = 0; i < FDO_MC_MAX_ROOTS; i++)
		if (fdo_mc_hw->r[i].state == FDO_MC_RS_FREE)
			break;
	if (i == FDO_MC_MAX_ROOTS) {
		fdo_mc_hw->full++;
		goto out;
	}
	r = &fdo_mc_hw->r[i];
	r->state = FDO_MC_RS_PENDING;
	r->stream = *k;
	memcpy(r->l4, l4, 4);
	r->when = jiffies;
	fdo_mc_root_seen(r, oif);
	hash_add(fdo_mc_hw->h, &r->hnode, fdo_mc_root_hash(k, l4));
	fdo_mc_hw->live++;
	/* Let the remaining vifs of this packet record their verdicts. */
	fdo_mc_hw_kick(HZ / 10);
out:
	spin_unlock_bh(&fdo_mc_lock);
}

/* An outbound or forward policy may claim multicast: leave it to the stack. */
static bool fdo_mc_xfrm_allows(void)
{
	return fdo_tnl_net_xfrm_allows(&init_net, XFRM_POLICY_OUT) &&
	       fdo_tnl_net_xfrm_allows(&init_net, XFRM_POLICY_FWD);
}

/* The stack changes this packet in a way the replication chain cannot. */
static bool fdo_mc_skb_rewritten(const struct sk_buff *skb)
{
	enum ip_conntrack_info ctinfo;
	const struct nf_conn *ct = nf_ct_get(skb, &ctinfo);

	return (ct && (READ_ONCE(ct->status) & IPS_NAT_MASK)) ||
	       secpath_exists(skb) ||
	       (skb_dst(skb) && dst_xfrm(skb_dst(skb)));
}

/*
 * st->in is not the ingress here: ip6mr_forward2() has already moved
 * skb->dev, and ip_mc_output() passes none. skb_iif is what ipmr itself
 * recorded, and the FORWARDED flag excludes the router's own multicast.
 */
static unsigned int fdo_mc_nf_hook(void *priv, struct sk_buff *skb,
				   const struct nf_hook_state *st)
{
	struct fdo_mc_key k = {};
	unsigned int off;
	u8 l4[4];

	if (!st->out || !skb->skb_iif || !READ_ONCE(fdo_mc_hw))
		return NF_ACCEPT;
	if (st->pf == NFPROTO_IPV4) {
		const struct iphdr *ip = ip_hdr(skb);

		if (!ipv4_is_multicast(ip->daddr) || ip->protocol != IPPROTO_UDP ||
		    ip->ihl != 5 || ip_is_fragment(ip) ||
		    !(IPCB(skb)->flags & IPSKB_FORWARDED))
			return NF_ACCEPT;
		k.kind = FDO_MC_IP4;
		memcpy(k.src, &ip->saddr, 4);
		memcpy(k.grp, &ip->daddr, 4);
		off = sizeof(*ip);
	} else {
		const struct ipv6hdr *ip6 = ipv6_hdr(skb);

		if (!ipv6_addr_is_multicast(&ip6->daddr) ||
		    ip6->nexthdr != IPPROTO_UDP ||
		    !(IP6CB(skb)->flags & IP6SKB_FORWARDED))
			return NF_ACCEPT;
		k.kind = FDO_MC_IP6;
		memcpy(k.src, &ip6->saddr, 16);
		memcpy(k.grp, &ip6->daddr, 16);
		off = sizeof(*ip6);
	}
	if (fdo_mc_skb_rewritten(skb) || !fdo_mc_xfrm_allows() ||
	    skb->len < (unsigned int)(skb_network_offset(skb) + off +
				      sizeof(struct udphdr)) ||
	    skb_copy_bits(skb, skb_network_offset(skb) + off, l4, sizeof(l4)) ||
	    !(l4[2] | l4[3]))
		return NF_ACCEPT;
	k.iif = skb->skb_iif;
	fdo_mc_learn(&k, l4, st->out->ifindex);
	return NF_ACCEPT;
}

/* Last priority: only packets every filter and NAT hook accepted teach. */
static const struct nf_hook_ops fdo_mc_nf_ops[] = {
	{ .hook = fdo_mc_nf_hook, .pf = NFPROTO_IPV4,
	  .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP_PRI_LAST },
	{ .hook = fdo_mc_nf_hook, .pf = NFPROTO_IPV6,
	  .hooknum = NF_INET_POST_ROUTING, .priority = NF_IP6_PRI_LAST },
};

/* The router itself listens on the ingress: ipmr would deliver a copy. */
bool fdo_mc_host_member(struct net_device *dev, const struct fdo_mc_key *k)
{
	bool hit = false;

	rcu_read_lock();
	if (k->kind == FDO_MC_IP4) {
		struct in_device *in = __in_dev_get_rcu(dev);
		struct ip_mc_list *im;
		__be32 g;

		memcpy(&g, k->grp, sizeof(g));
		for (im = in ? rcu_dereference(in->mc_list) : NULL; im && !hit;
		     im = rcu_dereference(im->next_rcu))
			hit = im->multiaddr == g;
	} else {
		struct inet6_dev *in6 = __in6_dev_get(dev);
		struct ifmcaddr6 *mc;
		struct in6_addr g;

		memcpy(&g, k->grp, sizeof(g));
		for (mc = in6 ? rcu_dereference(in6->mc_list) : NULL;
		     mc && !hit; mc = rcu_dereference(mc->next))
			hit = ipv6_addr_equal(&mc->mca_addr, &g);
	}
	rcu_read_unlock();
	return hit;
}

/*
 * The stack would not route what arrives on @in by the default table, or
 * would read the frame differently: a master (VRF, bond, bridge), a receive
 * handler, a second tag terminated above an ingress VLAN (the key carries
 * the outer VID only), or an ingress QoS map that sets the egress priority.
 */
static bool fdo_mc_ingress_held(struct net_device *in, struct net_device *phys,
				u16 vid)
{
	struct net_device *upper;
	struct list_head *iter;
	bool held;

	rcu_read_lock();
	held = netdev_master_upper_dev_get_rcu(in) ||
	       netdev_master_upper_dev_get_rcu(phys) ||
	       rcu_access_pointer(in->rx_handler) ||
	       rcu_access_pointer(phys->rx_handler) ||
	       (vid && vlan_dev_priv(in)->nr_ingress_mappings);
	if (vid)
		netdev_for_each_upper_dev_rcu(in, upper, iter)
			held |= is_vlan_dev(upper);
	rcu_read_unlock();
	return held;
}

/* Forwarded multicast leaves with priority 0: only that map entry applies. */
static u16 fdo_mc_member_tci(struct net_device *out, u16 vid)
{
	u16 tci;

	if (!vid)
		return 0;
	rcu_read_lock();
	tci = vid | vlan_dev_get_egress_qos_mask(out, 0);
	rcu_read_unlock();
	return tci;
}

/*
 * Admission under rtnl: no outbound or forward XFRM policy, an FDO ingress
 * (a port or an 802.1Q VLAN on it) with the family armed, TTL punt active (the
 * FE forwards an expiring packet), no L2 role and no G4 UDP class (F-323), no
 * local member on any interface of the stream, and per member an FDO egress of the same kind whose MTU covers
 * what the ingress port admits, a resolvable no-confirm TX FQ and no software
 * egress qdisc. Fills @lw; 0 or a reason.
 */
static int fdo_mc_admit(const struct fdo_mc_root *r,
			const struct fdo_mc_node *c, unsigned int n,
			struct fdo_mc_lowered *lw)
{
	u8 fam = r->stream.kind == FDO_MC_IP4 ? FDO_FAM_V4 : FDO_FAM_V6;
	u16 eth = r->stream.kind == FDO_MC_IP4 ? ETH_P_IP : ETH_P_IPV6;
	struct net_device *in, *iphys, *out, *ophys;
	unsigned int i, mtu;
	u8 oport;
	u32 fqid;
	u16 vid;

	ASSERT_RTNL();
	memset(lw, 0, sizeof(*lw));
	if (!fdo_mc_xfrm_allows())
		return FDO_MC_R_XFRM;
	in = __dev_get_by_index(&init_net, r->stream.iif);
	iphys = fdo_mc_phys(in, &lw->vid);
	if (!iphys || fdo_hw_dev_port(iphys, &lw->port) ||
	    !(fdo_hw_port_family_mask(lw->port) & fam) ||
	    fdo_hw_port_is_l2(lw->port) || fdo_hw_get_udp_class(lw->port) ||
	    !fdo_hw_port_ttl_punt(lw->port) ||
	    (lw->vid && !fdo_hw_vlan_offload_armed()) ||
	    fdo_mc_ingress_held(in, iphys, lw->vid)) {
		fdo_mc_hw->ingress++;
		return FDO_MC_R_IIF;
	}
	if (fdo_mc_host_member(in, &r->stream)) {
		fdo_mc_hw->host++;
		return FDO_MC_R_HOST;
	}
	lw->iif = iphys->ifindex;
	mtu = max(in->mtu, iphys->mtu);
	for (i = 0; i < n; i++) {
		struct fman_pcd_mc_member *m = &lw->m[i];

		out = __dev_get_by_index(&init_net, c[i].oif);
		ophys = fdo_mc_phys(out, &vid);
		if (!ophys || fdo_hw_dev_port(ophys, &oport) ||
		    fdo_hw_port_is_l2(oport) ||
		    (vid && !(fdo_hw_vlan_offload_armed() &&
			      fdo_vlan_push_only_enabled())) ||
		    fdo_hw_dev_has_soft_qdisc(out->ifindex) ||
		    fdo_hw_dev_has_soft_qdisc(ophys->ifindex) ||
		    dpaa_ceetm_dscp_map_active(ophys) ||
		    fdo_hw_oif_fqid_cached(ophys->ifindex, &fqid) || !fqid)
			return FDO_MC_R_OIF;
		/* ip_mc_output() and ip6_finish_output() loop a copy back. */
		if (fdo_mc_host_member(out, &r->stream)) {
			fdo_mc_hw->host++;
			return FDO_MC_R_HOST;
		}
		if (out->mtu < mtu)
			return FDO_MC_R_MTU;
		lw->oif[i] = ophys->ifindex;
		m->tx_fqid = fqid;
		m->eth_type = eth;
		m->vlan_tci = fdo_mc_member_tci(out, vid);
		memcpy(m->dst, c[i].dmac, ETH_ALEN);
		memcpy(m->src, out->dev_addr, ETH_ALEN);
	}
	return 0;
}

/*
 * Add the root's hits since the last call to its MFC entry, as ipmr and ip6mr
 * count a packet: L3 bytes, and the time of the last one. Caller holds
 * fdo_mc_hw_mutex.
 */
static void fdo_mc_root_count(struct fdo_mc_root *r)
{
	struct fman *fm = fdo_hw_get_fman();
	u64 pkts, bytes, dp, db, l2;
	struct mr_mfc *c;
	int idx;

	if (!fm || fman_pcd_fe_flow_get_stats_identified(fm, r->lw.port, r->key,
							 FDO_MC_ROOT_KEY_SIZE,
							 FMAN_PCD_FE_OWNER_MC,
							 r->token, &pkts, &bytes,
							 NULL))
		return;
	/* The two words are read while the hardware writes them. */
	if (pkts <= r->pkts || bytes < r->bytes)
		return;
	dp = pkts - r->pkts;
	db = bytes - r->bytes;
	r->pkts = pkts;
	r->bytes = bytes;
	l2 = dp * (ETH_HLEN + (r->lw.vid ? VLAN_HLEN : 0));
	db = db > l2 ? db - l2 : 0;

	spin_lock_bh(&fdo_mc_lock);
	idx = fdo_mc_tbl ? fdo_mc_stream_group(fdo_mc_tbl, &r->stream) : -1;
	c = idx >= 0 ? fdo_mc_mfc[idx] : NULL;
	if (c) {
		atomic_long_add(dp, &c->mfc_un.res.pkt);
		atomic_long_add(db, &c->mfc_un.res.bytes);
		WRITE_ONCE(c->mfc_un.res.lastuse, jiffies);
	}
	spin_unlock_bh(&fdo_mc_lock);
}

/* Caller holds fdo_mc_hw_mutex. -ENOENT (drained by a disarm) is settled. */
static int fdo_mc_root_delete(struct fdo_mc_root *r)
{
	struct fman *fm = fdo_hw_get_fman();
	int rc;

	fdo_mc_root_count(r);
	rc = fm ? fman_pcd_fe_flow_del_identified(fm, r->lw.port, r->key,
						       FDO_MC_ROOT_KEY_SIZE,
						       FMAN_PCD_FE_OWNER_MC,
						       r->token) : -ENODEV;

	if (rc == -ENOENT || rc == -ESTALE)
		rc = 0;
	spin_lock_bh(&fdo_mc_lock);
	if (rc) {
		r->state = FDO_MC_RS_UNSETTLED;
		fdo_mc_hw->errors++;
	} else {
		fdo_mc_hw->deletes++;
		fdo_mc_root_free(r);
	}
	spin_unlock_bh(&fdo_mc_lock);
	if (!rc)
		module_put(THIS_MODULE);	/* taken by the install */
	return rc;
}

static void fdo_mc_root_fail(struct fdo_mc_root *r, int reason)
{
	spin_lock_bh(&fdo_mc_lock);
	r->state = FDO_MC_RS_FAILED;
	r->when = jiffies;
	if (reason > 0 && reason < FDO_MC_R_NR)
		fdo_mc_tbl->refused[reason]++;
	spin_unlock_bh(&fdo_mc_lock);
}

static bool fdo_mc_oif_in(s32 oif, const s32 *set, unsigned int n)
{
	unsigned int i;

	for (i = 0; i < n; i++)
		if (set[i] == oif)
			return true;
	return false;
}

/* One root against the current group table. Caller holds rtnl + mutex. */
static void fdo_mc_root_reconcile(struct fdo_mc_root *r)
{
	struct fdo_mc_lowered lw;
	struct fdo_mc_node c[FDO_MC_CHAIN_MAX];
	s32 seen[FDO_MC_MAX_LISTENERS];
	struct fman *fm = fdo_hw_get_fman();
	unsigned int i, nseen;
	int n = 0, idx, rc;
	bool subset = true;
	u8 state;

	if (READ_ONCE(r->state) == FDO_MC_RS_FREE)
		return;
	spin_lock_bh(&fdo_mc_lock);
	state = r->state;
	nseen = r->nseen;
	memcpy(seen, r->seen, sizeof(seen));
	idx = fdo_mc_stream_group(fdo_mc_tbl, &r->stream);
	if (idx >= 0)
		n = fdo_mc_chain_build(&fdo_mc_tbl->g[idx], c);
	if (state == FDO_MC_RS_FAILED &&
	    time_after(jiffies, r->when + 6 * FDO_MC_RETRY))
		fdo_mc_root_free(r);
	spin_unlock_bh(&fdo_mc_lock);

	switch (state) {
	case FDO_MC_RS_UNSETTLED:
		fdo_mc_root_delete(r);
		return;
	case FDO_MC_RS_PENDING:
		if (!n || fdo_flow_policy_admission_fenced()) {
			spin_lock_bh(&fdo_mc_lock);
			fdo_mc_root_free(r);
			spin_unlock_bh(&fdo_mc_lock);
			return;
		}
		for (i = 0; i < n; i++)
			if (!fdo_mc_oif_in(c[i].oif, seen, nseen)) {
				/* Dropped by a netfilter hook on that vif. */
				fdo_mc_hw->unseen++;
				fdo_mc_root_fail(r, 0);
				return;
			}
		rc = fdo_mc_admit(r, c, n, &lw);
		if (rc) {
			fdo_mc_root_fail(r, rc);
			return;
		}
		if (!fdo_mc_root_key(&r->stream, r->l4, lw.vid, r->key) || !fm) {
			fdo_mc_root_fail(r, 0);
			return;
		}
		/*
		 * A live or unsettled root pins the module: only this table
		 * knows the token that deletes it.
		 */
		if (!try_module_get(THIS_MODULE)) {
			fdo_mc_root_fail(r, 0);
			return;
		}
		r->token = fman_pcd_fe_alloc_token();
		rc = fman_pcd_fe_mc_root_add(fm, lw.port, 0, r->key,
					     FDO_MC_ROOT_KEY_SIZE, lw.m, n,
					     r->token);
		if (rc) {
			module_put(THIS_MODULE);
			fdo_mc_hw->errors++;
			fdo_mc_root_fail(r, 0);
			return;
		}
		spin_lock_bh(&fdo_mc_lock);
		r->state = FDO_MC_RS_INSTALLED;
		r->n = n;
		for (i = 0; i < n; i++)
			r->oif[i] = c[i].oif;
		r->lw = lw;
		r->pkts = 0;
		r->bytes = 0;
		fdo_mc_hw->installs++;
		spin_unlock_bh(&fdo_mc_lock);
		return;
	case FDO_MC_RS_INSTALLED:
		fdo_mc_root_count(r);
		break;
	default:
		return;
	}

	if (!n || fdo_mc_admit(r, c, n, &lw) || lw.port != r->lw.port ||
	    lw.vid != r->lw.vid) {
		fdo_mc_root_delete(r);
		return;
	}
	for (i = 0; i < n; i++)
		subset &= fdo_mc_oif_in(c[i].oif, r->oif, r->n);
	if (n == r->n && subset && !memcmp(lw.m, r->lw.m, sizeof(lw.m)))
		return;
	/* A new egress was never seen accepted: relearn in software. */
	if (!subset || !fm) {
		fdo_mc_root_delete(r);
		return;
	}
	rc = fman_pcd_fe_mc_root_update(fm, r->lw.port, r->key,
					FDO_MC_ROOT_KEY_SIZE, lw.m, n,
					r->token);
	if (rc) {
		fdo_mc_hw->errors++;
		fdo_mc_root_delete(r);
		return;
	}
	spin_lock_bh(&fdo_mc_lock);
	r->n = n;
	for (i = 0; i < n; i++)
		r->oif[i] = c[i].oif;
	r->lw = lw;
	fdo_mc_hw->updates++;
	spin_unlock_bh(&fdo_mc_lock);
}

static void fdo_mc_hw_work_fn(struct work_struct *w)
{
	bool again;
	unsigned int i;

	rtnl_lock();
	mutex_lock(&fdo_mc_hw_mutex);
	if (!fdo_mc_hw) {
		mutex_unlock(&fdo_mc_hw_mutex);
		rtnl_unlock();
		return;
	}
	for (i = 0; i < FDO_MC_MAX_ROOTS; i++)
		fdo_mc_root_reconcile(&fdo_mc_hw->r[i]);
	spin_lock_bh(&fdo_mc_lock);
	again = fdo_mc_hw->live;
	/* Host joins and admission changes have no event: poll while live. */
	if (again)
		fdo_mc_hw_kick(HZ);
	spin_unlock_bh(&fdo_mc_lock);
	mutex_unlock(&fdo_mc_hw_mutex);
	rtnl_unlock();
}

/*
 * Withdraw every root on ingress @hw_port_id (0xff: none) or touching
 * @ifindex as ingress or member, itself or under a VLAN (<= 0: none), under
 * rtnl, before a port disarm, a CEETM change or an unregister. A failed
 * delete stays listed and vetoes the caller, like the bridge owners.
 */
int fdo_mc_dev_quiesce(u8 hw_port_id, int ifindex)
{
	struct fdo_mc_root *r;
	unsigned int i;
	int rc = 0;

	ASSERT_RTNL();
	mutex_lock(&fdo_mc_hw_mutex);
	for (i = 0; fdo_mc_hw && i < FDO_MC_MAX_ROOTS; i++) {
		r = &fdo_mc_hw->r[i];
		if (r->state != FDO_MC_RS_INSTALLED &&
		    r->state != FDO_MC_RS_UNSETTLED)
			continue;
		if (!((hw_port_id != 0xff && r->lw.port == hw_port_id) ||
		      (ifindex > 0 && (r->stream.iif == ifindex ||
				       r->lw.iif == ifindex ||
				       fdo_mc_oif_in(ifindex, r->oif, r->n) ||
				       fdo_mc_oif_in(ifindex, r->lw.oif, r->n)))))
			continue;
		if (fdo_mc_root_delete(r))
			rc = -EBUSY;
	}
	mutex_unlock(&fdo_mc_hw_mutex);
	return rc;
}

/* vlan_offload=0: withdraw every root that strips or inserts a tag. */
int fdo_mc_vlan_flush(void)
{
	struct fdo_mc_root *r;
	unsigned int i, j;
	int rc = 0;
	bool tag;

	if (!READ_ONCE(fdo_mc_hw))
		return 0;
	rtnl_lock();
	mutex_lock(&fdo_mc_hw_mutex);
	for (i = 0; fdo_mc_hw && i < FDO_MC_MAX_ROOTS; i++) {
		r = &fdo_mc_hw->r[i];
		if (r->state != FDO_MC_RS_INSTALLED &&
		    r->state != FDO_MC_RS_UNSETTLED)
			continue;
		tag = r->lw.vid;
		for (j = 0; j < r->n; j++)
			tag |= r->lw.m[j].vlan_tci != 0;
		if (tag && fdo_mc_root_delete(r))
			rc = -EBUSY;
	}
	mutex_unlock(&fdo_mc_hw_mutex);
	rtnl_unlock();
	return rc;
}

/*
 * Policy revocation (fdo_flow_policy_revoke()): delete every root and forget
 * every verdict learnt before it. The caller has fenced admission and waited
 * for the netfilter hooks in flight; the mutex orders this against an install
 * that read the fence before it closed. A failed delete stays UNSETTLED, is
 * retried by the worker, and keeps the revocation unresolved.
 *
 * A packet parked in NFQUEUE under the old policy can still come out after the
 * fence opens, so nothing is learnt for another FDO_MC_HOLD.
 */
int fdo_mc_policy_revoke(void)
{
	struct fdo_mc_root *r;
	unsigned int i;
	int rc = 0;

	rc = fdo_bridge_mc_revoke();
	if (!READ_ONCE(fdo_mc_hw))
		return rc;
	rtnl_lock();
	mutex_lock(&fdo_mc_hw_mutex);
	if (fdo_mc_hw)
		WRITE_ONCE(fdo_mc_hw->hold, (jiffies + FDO_MC_HOLD) | 1);
	for (i = 0; fdo_mc_hw && i < FDO_MC_MAX_ROOTS; i++) {
		r = &fdo_mc_hw->r[i];
		if (r->state == FDO_MC_RS_INSTALLED ||
		    r->state == FDO_MC_RS_UNSETTLED) {
			if (fdo_mc_root_delete(r))
				rc = -EBUSY;
			continue;
		}
		spin_lock_bh(&fdo_mc_lock);
		if (r->state != FDO_MC_RS_FREE)
			fdo_mc_root_free(r);
		spin_unlock_bh(&fdo_mc_lock);
	}
	mutex_unlock(&fdo_mc_hw_mutex);
	rtnl_unlock();
	return rc;
}

static int fdo_mc_stats_get(char *buf, const struct kernel_param *kp)
{
	unsigned int installed = 0, listeners = 0, i;
	struct fdo_mc_node c[FDO_MC_CHAIN_MAX];
	int len, n;

	if (!READ_ONCE(fdo_mc_tbl))
		return scnprintf(buf, PAGE_SIZE, "off\n");

	spin_lock_bh(&fdo_mc_lock);
	if (!fdo_mc_tbl) {
		spin_unlock_bh(&fdo_mc_lock);
		return scnprintf(buf, PAGE_SIZE, "off\n");
	}
	for (i = 0; i < FDO_MC_MAX_GROUPS; i++) {
		n = fdo_mc_chain_build(&fdo_mc_tbl->g[i], c);
		installed += n > 0;
		listeners += fdo_mc_tbl->g[i].n;
	}
	len = scnprintf(buf, PAGE_SIZE,
			"groups=%u installable=%u listeners=%u syncs=%u events=%u join_lossy=%u sg_lossy=%u hw=%s\n",
			fdo_mc_tbl->n_groups, installed, listeners,
			fdo_mc_tbl->syncs, fdo_mc_events,
			fdo_mc_tbl->join_lossy, fdo_mc_tbl->sg_lossy, fdo_mc_hw ? "on" : "off");
	if (fdo_mc_hw)
		len += scnprintf(buf + len, PAGE_SIZE - len,
				 "roots=%u installs=%u updates=%u deletes=%u errors=%u unseen=%u full=%u ingress=%u host=%u\n",
				 fdo_mc_hw->live, fdo_mc_hw->installs,
				 fdo_mc_hw->updates, fdo_mc_hw->deletes,
				 fdo_mc_hw->errors, fdo_mc_hw->unseen,
				 fdo_mc_hw->full, fdo_mc_hw->ingress,
				 fdo_mc_hw->host);
	for (i = 1; i < FDO_MC_R_NR; i++)
		len += scnprintf(buf + len, PAGE_SIZE - len, "refused_%s=%u\n",
				 fdo_mc_reason_name(i), fdo_mc_tbl->refused[i]);
	spin_unlock_bh(&fdo_mc_lock);
	len += fdo_bridge_mc_stats(buf + len, PAGE_SIZE - len);
	return len;
}

static const struct kernel_param_ops fdo_mc_stats_ops = {
	.get = fdo_mc_stats_get,
};
module_param_cb(mc_stats, &fdo_mc_stats_ops, NULL, 0444);
MODULE_PARM_DESC(mc_stats,
		 "Read-only W3-5 multicast counters (groups, hardware roots, fallback reasons, INV0 SYNCs)");

/*
 * Bridge MDB members that joined before the switchdev notifier existed are
 * not replayed; with a bridge already present, incremental L2 groups could
 * miss a member, so they are not created at all (join_lossy).
 */
static bool fdo_mc_bridge_present(void)
{
	struct net_device *dev;
	bool found = false;

	rtnl_lock();
	for_each_netdev(&init_net, dev)
		if (netif_is_bridge_master(dev)) {
			found = true;
			break;
		}
	rtnl_unlock();
	return found;
}

/* Delete every root; a failure leaves the record to the next table drain. */
static void fdo_mc_hw_exit(void)
{
	struct fdo_mc_hw *hw;
	unsigned int i;

	if (fdo_mc_nf_on)
		nf_unregister_net_hooks(&init_net, fdo_mc_nf_ops,
					ARRAY_SIZE(fdo_mc_nf_ops));
	fdo_mc_nf_on = false;
	rtnl_lock();
	mutex_lock(&fdo_mc_hw_mutex);
	hw = fdo_mc_hw;
	for (i = 0; hw && i < FDO_MC_MAX_ROOTS; i++)
		if ((hw->r[i].state == FDO_MC_RS_INSTALLED ||
		     hw->r[i].state == FDO_MC_RS_UNSETTLED) &&
		    fdo_mc_root_delete(&hw->r[i]))
			fdo_pr_warn("mc_offload: root on port %u not deleted at exit\n",
				    hw->r[i].lw.port);
	spin_lock_bh(&fdo_mc_lock);
	WRITE_ONCE(fdo_mc_hw, NULL);
	spin_unlock_bh(&fdo_mc_lock);
	mutex_unlock(&fdo_mc_hw_mutex);
	rtnl_unlock();
	cancel_delayed_work_sync(&fdo_mc_hw_work);
	vfree(hw);
}

void fdo_mc_exit(void)
{
	struct fdo_mc_table *t = fdo_mc_tbl;

	if (!t)
		return;
	fdo_mc_hw_exit();
	if (fdo_mc_fib_on)
		unregister_fib_notifier(&init_net, &fdo_mc_fib_nb);
	if (fdo_mc_sd_on)
		unregister_switchdev_blocking_notifier(&fdo_mc_sd_nb);
	if (fdo_mc_nd_on)
		unregister_netdevice_notifier(&fdo_mc_nd_nb);
	fdo_mc_fib_on = fdo_mc_sd_on = fdo_mc_nd_on = false;
	/* FIB notifier callbacks run under RCU. */
	synchronize_rcu();
	spin_lock_bh(&fdo_mc_lock);
	WRITE_ONCE(fdo_mc_tbl, NULL);
	fdo_mc_mfc_sweep();
	spin_unlock_bh(&fdo_mc_lock);
	vfree(t);
}

/* An experimental intake never blocks fdo.ko: failures leave it off. */
int fdo_mc_init(void)
{
	struct fdo_mc_table *t;
	struct fdo_mc_hw *hw;
	int rc;

	if (!fdo_mc_offload)
		return 0;

	t = vzalloc(sizeof(*t));
	if (!t) {
		fdo_pr_warn("mc_offload: no memory for the group table, staying off\n");
		return 0;
	}
	t->join_lossy = fdo_mc_bridge_present();
	WRITE_ONCE(fdo_mc_tbl, t);
	hw = vzalloc(sizeof(*hw));
	if (hw) {
		hash_init(hw->h);
		WRITE_ONCE(fdo_mc_hw, hw);
	}

	rc = register_netdevice_notifier(&fdo_mc_nd_nb);
	if (rc)
		goto err;
	fdo_mc_nd_on = true;
	rc = register_switchdev_blocking_notifier(&fdo_mc_sd_nb);
	if (rc)
		goto err;
	fdo_mc_sd_on = true;
	rc = register_fib_notifier(&init_net, &fdo_mc_fib_nb, fdo_mc_fib_flush,
				   NULL);
	if (rc)
		goto err;
	fdo_mc_fib_on = true;
	if (hw) {
		rc = nf_register_net_hooks(&init_net, fdo_mc_nf_ops,
					   ARRAY_SIZE(fdo_mc_nf_ops));
		if (rc)
			goto err;
		fdo_mc_nf_on = true;
	}
	fdo_pr_info("mc_offload: on (max %u groups x %u members, %u routed hardware roots)\n",
		    FDO_MC_MAX_GROUPS, FDO_MC_MAX_LISTENERS,
		    hw ? FDO_MC_MAX_ROOTS : 0);
	return 0;
err:
	fdo_pr_warn("mc_offload: notifier registration failed (%d), staying off\n",
		    rc);
	fdo_mc_exit();
	return 0;
}
