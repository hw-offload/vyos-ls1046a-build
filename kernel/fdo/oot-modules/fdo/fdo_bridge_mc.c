// SPDX-License-Identifier: GPL-2.0
/*
 * fdo_bridge_mc.c: W3-5 bridged multicast (fdo.mc_offload).
 *
 * A (sender MAC, group MAC, TCI, EtherType) stream of a snooped group gets a
 * replication root (F-355) in the ingress port's L2_DA table. The copies keep
 * the Ethernet addresses and the TTL; only the tag may differ per port.
 *
 * The bridge's own state is the authority and nothing of it is mirrored here:
 * every check asks which ports joined the group (br_multicast_list_adjacent()),
 * whether a querier and no router port exists, and where the FDB has the
 * sender. A root is installed only when software was seen to send the stream
 * to exactly the ports that joined. Any bridge event, and a five-second poll,
 * repeats the check; a root that differs is deleted and learnt again.
 *
 * IGMP and MLD always have TTL 1, so the TTL punt (F-334) keeps them, and every
 * other expiring packet, on the CPU: no root without it. The L2 key has no IP
 * address, and 32 IPv4 groups share a MAC: joined groups that collide stay in
 * software.
 *
 * Lock order: rtnl -> fdo_bridge_lock (the callers') -> fdo_brmc_lock.
 */

#include <linux/etherdevice.h>
#include <linux/if_bridge.h>
#include <linux/if_vlan.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/netdevice.h>
#include <linux/rtnetlink.h>
#include <linux/skbuff.h>
#include <linux/slab.h>
#include <linux/unaligned.h>
#include <net/ip.h>
#include <net/if_inet6.h>
#include <linux/fsl/dpaa_flow_offload.h>
#include <linux/fsl/fman_pcd.h>
#include <linux/fsl/fman_pcd_mc.h>
#include <uapi/linux/fdo/fdo.h>

#include "include/fdo_internal.h"
#include "include/fdo_mc.h"

#define FDO_BRMC_ROOTS		64
#define FDO_BRMC_SETTLE		(HZ / 10)	/* time for every copy to be seen */
#define FDO_BRMC_RETRY		(10 * HZ)
#define FDO_BRMC_PORTS		16
#define FDO_BRMC_HOLD		(5 * HZ)	/* NFQUEUE can still release old verdicts */

enum fdo_brmc_state {
	FDO_BRMC_FREE,
	FDO_BRMC_PENDING,
	FDO_BRMC_INSTALLED,
	FDO_BRMC_FAILED,
	FDO_BRMC_UNSETTLED,	/* delete failed: the key is still ours */
};

/* What a root forwards; compared as a whole, so zeroed first. */
struct fdo_brmc_set {
	unsigned int n;
	int oif[FDO_MC_MAX_LISTENERS];
	struct fman_pcd_mc_member m[FDO_MC_MAX_LISTENERS];
};

struct fdo_brmc_root {
	u8 state;
	u8 port;
	bool dead;		/* the port's table is gone */
	bool many;		/* more copies seen than a chain can hold */
	u8 nseen;
	int in_ifindex;
	int br_ifindex;
	u16 vid;
	u8 key[FMAN_PCD_FE_L2_DA_KEY_SIZE];
	struct fdo_mc_key grp;	/* kind and group IP address */
	unsigned long when;
	u64 token;
	int seen[FDO_MC_MAX_LISTENERS];
	struct fdo_brmc_set set;
};

static DEFINE_SPINLOCK(fdo_brmc_lock);	/* slots and seen[], against the hook */
static struct fdo_brmc_root fdo_brmc[FDO_BRMC_ROOTS];
static unsigned long fdo_brmc_hold;	/* after a revocation: learn nothing before this */
static u32 fdo_brmc_installs, fdo_brmc_deletes, fdo_brmc_refused, fdo_brmc_errors;

#define FDO_BRMC_K_SA	ETH_ALEN
#define FDO_BRMC_K_TCI	(2 * ETH_ALEN)
#define FDO_BRMC_K_ET	(2 * ETH_ALEN + 2)

/*
 * 224.0.0.0/24, ff02::/112, ff02::1:0/112 and the solicited-node groups carry
 * protocols the router itself listens to, and other groups share their MACs:
 * a root would take the router's own copy of them.
 */
static bool fdo_brmc_control_mac(const u8 *da)
{
	static const u8 v4[] = { 0x01, 0x00, 0x5e, 0x00, 0x00 };
	static const u8 v6[] = { 0x33, 0x33, 0x00, 0x00, 0x00 };
	static const u8 v6_1[] = { 0x33, 0x33, 0x00, 0x01, 0x00 };

	return !memcmp(da, v4, sizeof(v4)) || !memcmp(da, v6, sizeof(v6)) ||
	       !memcmp(da, v6_1, sizeof(v6_1)) ||
	       (da[0] == 0x33 && da[1] == 0x33 && da[2] == 0xff);
}

static bool fdo_brmc_group(const struct sk_buff *skb, struct fdo_mc_key *g)
{
	int off = skb_network_offset(skb);

	memset(g, 0, sizeof(*g));
	if (eth_hdr(skb)->h_proto == htons(ETH_P_IP)) {
		struct iphdr b;
		const struct iphdr *ip = skb_header_pointer(skb, off, sizeof(b), &b);

		if (!ip || !ipv4_is_multicast(ip->daddr) || ip->ttl < 2)
			return false;
		g->kind = FDO_MC_IP4;
		memcpy(g->grp, &ip->daddr, 4);
	} else {
		struct ipv6hdr b;
		const struct ipv6hdr *ip6 = skb_header_pointer(skb, off, sizeof(b), &b);

		if (!ip6 || !ipv6_addr_is_multicast(&ip6->daddr) ||
		    ip6->hop_limit < 2)
			return false;
		g->kind = FDO_MC_IP6;
		memcpy(g->grp, &ip6->daddr, 16);
	}
	return true;
}

/*
 * NF_BR_FORWARD, once per copy, after the bridge filter. @tci is the tag the
 * copy leaves with. On a filtering bridge the stream's VLAN is that tag or
 * @out's PVID, and @in received it untagged if it is @in's PVID. A wrong guess
 * fails the FDB or membership check, or gives a key that never matches.
 */
void fdo_bridge_mc_learn(const struct sk_buff *skb, struct net_device *in,
			 struct net_device *out, u16 tci)
{
	const struct ethhdr *eth = eth_hdr(skb);
	struct fdo_brmc_root *r, *slot = NULL;
	u8 key[FMAN_PCD_FE_L2_DA_KEY_SIZE];
	struct net_device *br;
	struct fdo_mc_key g;
	u16 pvid = 0, vid = 0;
	unsigned int i;

	if (!fdo_mc_enabled() || (tci & ~VLAN_VID_MASK) ||
	    fdo_flow_policy_admission_fenced() ||
	    fdo_brmc_control_mac(eth->h_dest) ||
	    !is_valid_ether_addr(eth->h_source) || !fdo_brmc_group(skb, &g))
		return;
	br = netdev_master_upper_dev_get_rcu(in);
	if (!br)
		return;
	if (br_vlan_enabled(br)) {
		vid = tci;
		if (!vid)
			br_vlan_get_pvid_rcu(out, &vid);
		br_vlan_get_pvid_rcu(in, &pvid);
		if (!vid)
			return;
		tci = vid == pvid ? 0 : vid;
	}
	fdo_bridge_key(key, eth->h_dest, eth->h_source, tci, eth->h_proto);

	spin_lock_bh(&fdo_brmc_lock);
	if (fdo_brmc_hold && time_before(jiffies, fdo_brmc_hold))
		goto out;
	for (i = 0; i < FDO_BRMC_ROOTS; i++) {
		r = &fdo_brmc[i];
		if (r->state == FDO_BRMC_FREE) {
			slot = slot ?: r;
			continue;
		}
		if (r->in_ifindex != in->ifindex ||
		    memcmp(r->key, key, sizeof(key)))
			continue;
		if (r->state == FDO_BRMC_FAILED &&
		    time_after(jiffies, r->when + FDO_BRMC_RETRY)) {
			slot = r;	/* learn it again */
			break;
		}
		if (r->state != FDO_BRMC_PENDING)
			goto out;
		if (memcmp(&r->grp, &g, sizeof(g)))
			r->many = true;	/* two groups on one MAC */
		goto seen;
	}
	if (!slot)
		goto out;
	r = slot;
	memset(r, 0, sizeof(*r));
	r->state = FDO_BRMC_PENDING;
	r->in_ifindex = in->ifindex;
	r->br_ifindex = br->ifindex;
	r->vid = vid;
	memcpy(r->key, key, sizeof(key));
	r->grp = g;
	r->when = jiffies;
	fdo_bridge_mc_kick(FDO_BRMC_SETTLE + 1);
seen:
	for (i = 0; i < r->nseen; i++)
		if (r->seen[i] == out->ifindex)
			goto out;
	if (r->nseen < FDO_MC_MAX_LISTENERS)
		r->seen[r->nseen++] = out->ifindex;
	else
		r->many = true;
out:
	spin_unlock_bh(&fdo_brmc_lock);
}

/*
 * Does one entry of the bridge's list belong to root @r? 1: the same group,
 * 0: unrelated, -1: a source-specific entry or another group with the same
 * MAC, which the L2 key cannot tell apart.
 */
static int fdo_brmc_match(const struct fdo_brmc_root *r, const struct br_ip *ip)
{
	u8 mac[ETH_ALEN];

	if (ip->vid != r->vid)
		return 0;
	if (r->grp.kind == FDO_MC_IP4 && ip->proto == htons(ETH_P_IP)) {
		ip_eth_mc_map(ip->dst.ip4, mac);
		if (!ether_addr_equal(mac, r->key))
			return 0;
		return !ip->src.ip4 && !memcmp(&ip->dst.ip4, r->grp.grp, 4) ? 1 : -1;
	}
	if (r->grp.kind == FDO_MC_IP6 && ip->proto == htons(ETH_P_IPV6)) {
		ipv6_eth_mc_map(&ip->dst.ip6, mac);
		if (!ether_addr_equal(mac, r->key))
			return 0;
		return ipv6_addr_any(&ip->src.ip6) &&
		       !memcmp(&ip->dst.ip6, r->grp.grp, 16) ? 1 : -1;
	}
	if (ip->proto == htons(ETH_P_IP) || ip->proto == htons(ETH_P_IPV6))
		return 0;
	return ether_addr_equal(ip->dst.mac_addr, r->key) ? -1 : 0;
}

/* Joined entries on every port of the bridge except @dev, or -1. */
static int fdo_brmc_count_others(const struct fdo_brmc_root *r,
				 struct net_device *dev)
{
	struct br_ip_list *e, *tmp;
	LIST_HEAD(l);
	int n = 0, m;

	br_multicast_list_adjacent(dev, &l);
	list_for_each_entry_safe(e, tmp, &l, list) {
		m = fdo_brmc_match(r, &e->addr);
		n = m < 0 || n < 0 ? -1 : n + m;
		list_del(&e->list);
		kfree(e);
	}
	return n;
}

/*
 * From "all but this port" counts to membership: with T joined entries on S
 * ports the counts add up to (S - 1) * T, and port i has T - count[i] of them.
 * A list read while it changed does not add up. Returns T or -1.
 */
int fdo_bridge_mc_members(const int *count, unsigned int s, bool *joined)
{
	int sum = 0, t;
	unsigned int i;

	if (s < 2)
		return -1;
	for (i = 0; i < s; i++) {
		if (count[i] < 0)
			return -1;
		sum += count[i];
	}
	if (sum % (int)(s - 1))
		return -1;
	t = sum / (int)(s - 1);
	for (i = 0; i < s; i++) {
		if (t - count[i] != 0 && t - count[i] != 1)
			return -1;
		joined[i] = t - count[i];
	}
	return t;
}
#ifdef FDO_KUNIT_EXPORTS
EXPORT_SYMBOL_GPL(fdo_bridge_mc_members);
#endif

/* The router itself wants the stream: the chain has no copy for the CPU. */
static bool fdo_brmc_host(struct net_device *br, const struct fdo_mc_key *g)
{
	struct net_device *upper;
	struct list_head *iter;
	bool host;

	if ((br->flags & (IFF_PROMISC | IFF_ALLMULTI)) || br_multicast_router(br))
		return true;
	rcu_read_lock();
	host = fdo_mc_host_member(br, g);
	netdev_for_each_upper_dev_rcu(br, upper, iter)
		host |= fdo_mc_host_member(upper, g);
	rcu_read_unlock();
	return host;
}

/* What the hardware should do for @r now; false: leave it to the bridge. */
static bool fdo_brmc_resolve(const struct fdo_brmc_root *r, u8 *iport,
			     struct fdo_brmc_set *set)
{
	struct net_device *br = __dev_get_by_index(&init_net, r->br_ifindex);
	struct net_device *in = __dev_get_by_index(&init_net, r->in_ifindex);
	struct net_device *port[FDO_BRMC_PORTS], *dev;
	u16 tci = get_unaligned_be16(r->key + FDO_BRMC_K_TCI), vid;
	u16 et = get_unaligned_be16(r->key + FDO_BRMC_K_ET);
	bool joined[FDO_BRMC_PORTS], tagged, filtering;
	int count[FDO_BRMC_PORTS];
	struct list_head *iter;
	unsigned int i, s = 0;
	u8 oport;

	ASSERT_RTNL();
	memset(set, 0, sizeof(*set));
	if (!fdo_mc_enabled() || !br || !in || !netif_is_bridge_master(br) ||
	    !fdo_bridge_mc_base_ok(br, in, et == ETH_P_IP ? FDO_FAM_V4 : FDO_FAM_V6,
				   iport) ||
	    !fdo_hw_port_ttl_punt(*iport) ||
	    !br_multicast_enabled(br) ||
	    !br_multicast_has_querier_anywhere(in, et) ||
	    fdo_bridge_in_has_vif(in, tci) ||
	    !fdo_bridge_vid(br, in, tci, &vid) || vid != r->vid ||
	    br_fdb_find_port(br, r->key + FDO_BRMC_K_SA, vid) != in ||
	    fdo_brmc_host(br, &r->grp))
		return false;
	filtering = br_vlan_enabled(br);
	netdev_for_each_lower_dev(br, dev, iter) {
		if (s == FDO_BRMC_PORTS ||
		    br_multicast_has_router_adjacent(dev, et))
			return false;
		port[s] = dev;
		count[s++] = fdo_brmc_count_others(r, dev);
	}
	if (fdo_bridge_mc_members(count, s, joined) < 1)
		return false;
	for (i = 0; i < s; i++) {
		struct fman_pcd_mc_member *m = &set->m[set->n];

		if (!joined[i] || port[i] == in)
			continue;
		tagged = tci;
		if (set->n == FDO_MC_MAX_LISTENERS ||
		    !fdo_bridge_member_ok(port[i], br, &oport) ||
		    br_port_flag_is_set(port[i], BR_MULTICAST_TO_UNICAST) ||
		    port[i]->mtu < in->mtu ||
		    fdo_hw_dev_has_soft_qdisc(port[i]->ifindex) ||
		    dpaa_ceetm_dscp_map_active(port[i]) ||
		    (filtering && !fdo_bridge_vlan_ok(in, port[i], vid, tci, &tagged)) ||
		    fdo_hw_oif_fqid_cached(port[i]->ifindex, &m->tx_fqid) ||
		    !m->tx_fqid)
			return false;
		if ((tci || tagged) && (!fdo_hw_bridge_vlan_armed_port(*iport) ||
					!fdo_vlan_push_only_enabled()))
			return false;
		m->eth_type = et;
		m->vlan_tci = !tagged ? 0 : filtering ? vid : tci;
		ether_addr_copy(m->dst, r->key);
		ether_addr_copy(m->src, r->key + FDO_BRMC_K_SA);
		set->oif[set->n++] = port[i]->ifindex;
	}
	return set->n;
}

/* Software sent the stream to exactly the ports the chain would serve. */
static bool fdo_brmc_seen_all(const struct fdo_brmc_root *r,
			      const struct fdo_brmc_set *set)
{
	unsigned int i, j;

	if (r->many || r->nseen != set->n)
		return false;
	for (i = 0; i < set->n; i++) {
		for (j = 0; j < r->nseen && r->seen[j] != set->oif[i]; j++)
			;
		if (j == r->nseen)
			return false;
	}
	return true;
}

static void fdo_brmc_state(struct fdo_brmc_root *r, u8 state)
{
	spin_lock_bh(&fdo_brmc_lock);
	r->state = state;
	r->when = jiffies;
	spin_unlock_bh(&fdo_brmc_lock);
}

static int fdo_brmc_delete(struct fdo_brmc_root *r)
{
	int rc = fdo_hw_l2_mc_root(r->port, r->key, r->set.m, r->set.oif,
				   r->set.n, r->token, r->dead ?
				   FDO_L2_MC_FORGET : FDO_L2_MC_DEL);

	if (rc) {
		if (r->state != FDO_BRMC_UNSETTLED)
			fdo_brmc_errors++;
		fdo_brmc_state(r, FDO_BRMC_UNSETTLED);
		return rc;
	}
	fdo_brmc_deletes++;
	fdo_brmc_state(r, FDO_BRMC_FREE);
	module_put(THIS_MODULE);
	return 0;
}

static void fdo_brmc_install(struct fdo_brmc_root *r, u8 port,
			     const struct fdo_brmc_set *set)
{
	int rc = -ENODEV;

	r->token = fman_pcd_fe_alloc_token();
	/* Only this table knows the token that deletes the root. */
	if (r->token && try_module_get(THIS_MODULE)) {
		rc = fdo_hw_l2_mc_root(port, r->key, set->m, set->oif, set->n,
				       r->token, FDO_L2_MC_ADD);
		if (rc)
			module_put(THIS_MODULE);
	}
	if (rc) {
		fdo_brmc_errors++;
		fdo_brmc_state(r, FDO_BRMC_FAILED);
		return;
	}
	r->port = port;
	r->set = *set;
	fdo_brmc_installs++;
	fdo_brmc_state(r, FDO_BRMC_INSTALLED);
}

/* Every root against the live bridge. Returns whether any slot is in use. */
bool fdo_bridge_mc_reconcile(void)
{
	struct fdo_brmc_set set;
	bool used = false, ok;
	unsigned int i;
	u8 port;

	ASSERT_RTNL();
	for (i = 0; i < FDO_BRMC_ROOTS; i++) {
		struct fdo_brmc_root *r = &fdo_brmc[i];

		switch (READ_ONCE(r->state)) {
		case FDO_BRMC_FREE:
			continue;
		case FDO_BRMC_UNSETTLED:
			fdo_brmc_delete(r);
			break;
		case FDO_BRMC_FAILED:
			if (time_after(jiffies, r->when + 6 * FDO_BRMC_RETRY))
				fdo_brmc_state(r, FDO_BRMC_FREE);
			break;
		case FDO_BRMC_INSTALLED:
			if (r->dead || !fdo_brmc_resolve(r, &port, &set) ||
			    port != r->port || memcmp(&set, &r->set, sizeof(set)))
				fdo_brmc_delete(r);
			break;
		case FDO_BRMC_PENDING:
			if (time_before(jiffies, r->when + FDO_BRMC_SETTLE)) {
				fdo_bridge_mc_kick(FDO_BRMC_SETTLE + 1);
				break;
			}
			ok = fdo_brmc_resolve(r, &port, &set);
			spin_lock_bh(&fdo_brmc_lock);
			ok = ok && fdo_brmc_seen_all(r, &set);
			spin_unlock_bh(&fdo_brmc_lock);
			if (ok) {
				fdo_brmc_install(r, port, &set);
			} else {
				fdo_brmc_refused++;
				fdo_brmc_state(r, FDO_BRMC_FAILED);
			}
			break;
		}
		used |= READ_ONCE(r->state) != FDO_BRMC_FREE;
	}
	return used;
}

/*
 * Withdraw the roots on ingress @hw_port_id (0xff: any) that touch @ifindex
 * (<= 0: any), or only those with a tag. A failure vetoes the caller.
 */
int fdo_bridge_mc_withdraw(u8 hw_port_id, int ifindex, bool tagged_only)
{
	unsigned int i, j;
	int rc = 0;

	ASSERT_RTNL();
	for (i = 0; i < FDO_BRMC_ROOTS; i++) {
		struct fdo_brmc_root *r = &fdo_brmc[i];
		bool tag = get_unaligned_be16(r->key + FDO_BRMC_K_TCI);
		bool hit = (hw_port_id == 0xff && ifindex <= 0) ||
			   (hw_port_id != 0xff && r->port == hw_port_id) ||
			   (ifindex > 0 && r->in_ifindex == ifindex);

		if (r->state != FDO_BRMC_INSTALLED &&
		    r->state != FDO_BRMC_UNSETTLED)
			continue;
		for (j = 0; j < r->set.n; j++) {
			tag |= r->set.m[j].vlan_tci != 0;
			hit |= ifindex > 0 && r->set.oif[j] == ifindex;
		}
		if (hit && (tag || !tagged_only) && fdo_brmc_delete(r))
			rc = -EBUSY;
	}
	return rc;
}

/* Forget every stream learnt but not installed, and learn nothing for a while. */
void fdo_bridge_mc_unlearn(void)
{
	unsigned int i;

	spin_lock_bh(&fdo_brmc_lock);
	fdo_brmc_hold = (jiffies + FDO_BRMC_HOLD) | 1;
	for (i = 0; i < FDO_BRMC_ROOTS; i++)
		if (fdo_brmc[i].state == FDO_BRMC_PENDING ||
		    fdo_brmc[i].state == FDO_BRMC_FAILED)
			fdo_brmc[i].state = FDO_BRMC_FREE;
	spin_unlock_bh(&fdo_brmc_lock);
}

/* The port's table was drained with the port: nothing is left to delete. */
void fdo_bridge_mc_forget(u8 hw_port_id)
{
	unsigned int i;

	for (i = 0; i < FDO_BRMC_ROOTS; i++)
		if (fdo_brmc[i].state == FDO_BRMC_INSTALLED &&
		    (hw_port_id == 0xff || fdo_brmc[i].port == hw_port_id))
			fdo_brmc[i].dead = true;
}

int fdo_bridge_mc_stats(char *buf, int size)
{
	unsigned int i, live = 0;

	for (i = 0; i < FDO_BRMC_ROOTS; i++)
		live += READ_ONCE(fdo_brmc[i].state) == FDO_BRMC_INSTALLED;
	return scnprintf(buf, size,
			 "bridged: roots=%u installs=%u deletes=%u refused=%u errors=%u\n",
			 live, fdo_brmc_installs, fdo_brmc_deletes,
			 fdo_brmc_refused, fdo_brmc_errors);
}
