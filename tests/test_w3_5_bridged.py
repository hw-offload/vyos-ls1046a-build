"""W3-5 bridged multicast: root encoder bytes, and fdo_bridge_mc.c as a whole
against a mock bridge (membership, hold-offs, learning, revocation)."""

import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FDO = ROOT / "kernel/fdo/oot-modules/fdo"
INC = ROOT / "kernel/common/files/include"

ENC = r"""
#include <stdio.h>
#include <linux/fsl/fman_pcd_mc.h>
int main(void)
{
	u8 r[FMAN_PCD_MC_REC_USED] = {0}, k[16] = { 1, 0, 0x5e, 1, 2, 3, 2, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 20, 8, 0 };
	int bad = 0;
	if (FMAN_PCD_MC_BR_REPL_OFF % 8 || fman_pcd_mc_encode_bridged_root(r, k, 0x0800, 0x7f012340, 0x4000000200ULL, 0x4000000140ULL))
		return 1;
	for (unsigned int i = 0; i < sizeof(r); i++) printf("%02x", r[i]);
	bad |= !fman_pcd_mc_encode_bridged_root(r, k, 0x86dd, 1, 0x200, 0);	/* not the key's type */
	k[12] = 0xa0; bad |= !fman_pcd_mc_encode_bridged_root(r, k, 0x0800, 1, 0x200, 0);	/* priority */
	k[12] = 0; k[0] = 0; bad |= !fman_pcd_mc_encode_bridged_root(r, k, 0x0800, 1, 0x200, 0);	/* unicast */
	k[0] = 1; bad |= !fman_pcd_mc_encode_bridged_root(r, k, 0x0800, 0, 0x200, 0);
	bad |= !fman_pcd_mc_encode_bridged_root(r, k, 0x0800, 1, 0x204, 0);
	return bad;
}
"""


def _run(tmp_path, name, text, *inc):
    src = tmp_path / f"{name}.c"
    src.write_text(text)
    exe = tmp_path / name
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-Wno-unused-function", "-Wno-uninitialized", "-Wno-address-of-packed-member", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", *[f"-I{i}" for i in inc], "-o", str(exe), str(src)], check=True)
    out = subprocess.run([str(exe)], capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return out.stdout


def test_bridged_root_bytes(tmp_path):
    rec = bytes.fromhex(_run(tmp_path, "enc", ENC, INC))
    want = bytearray(112)
    want[0:2] = ((24 // 4) << 6 | 40 // 4).to_bytes(2, "big")
    want[8:24] = bytes.fromhex("01005e0102030211223344550014" "0800")
    want[24:28] = bytes([0x04, 0x11, 0x12, 0x02])  # no 21|29: a bridge keeps the TTL
    want[40:44] = (0x012340).to_bytes(4, "big")
    want[44:46] = (20).to_bytes(2, "big")
    want[48:52] = (0x012340).to_bytes(4, "big")
    want[56:64] = (0x4000000200).to_bytes(8, "big")
    want[64:72] = (0x4000000140).to_bytes(8, "big")
    assert rec == bytes(want)


MOCK = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32; typedef uint64_t u64; typedef int32_t s32;
typedef uint16_t __be16; typedef uint32_t __be32;
#define FMAN_PCD_MC_HOST_TYPES
#include <linux/fsl/fman_pcd_mc.h>
#include "fdo_mc.h"
#define HZ 100
#define ETH_ALEN 6
#define ETH_P_IP 0x0800
#define ETH_P_IPV6 0x86dd
#define VLAN_VID_MASK 0x0fff
#define IFF_PROMISC 1
#define IFF_ALLMULTI 2
#define BR_MULTICAST_TO_UNICAST 1
#define FDO_FAM_V4 1
#define FDO_FAM_V6 2
#define FMAN_PCD_FE_L2_DA_KEY_SIZE 16
#define THIS_MODULE 0
#define READ_ONCE(x) (x)
#define ASSERT_RTNL() ((void)0)
#define DEFINE_SPINLOCK(n) bool n
#define spin_lock_bh(l) do { assert(!*(l)); *(l) = true; } while (0)
#define spin_unlock_bh(l) (*(l) = false)
#define time_after(a, b) ((long)((b) - (a)) < 0)
#define time_before(a, b) time_after(b, a)
#define rcu_read_lock() ((void)0)
#define rcu_read_unlock() ((void)0)
#define scnprintf snprintf
#define kfree free
struct list_head { struct list_head *next, *prev; };
#define LIST_HEAD(n) struct list_head n = { &n, &n }
#define list_for_each_entry_safe(e, t, h, m) \
	for (e = (void *)(h)->next, t = (void *)e->m.next; (void *)e != (void *)(h); e = t, t = (void *)e->m.next)
static void list_del(struct list_head *e) { e->prev->next = e->next; e->next->prev = e->prev; }
struct ethhdr { u8 h_dest[6], h_source[6]; __be16 h_proto; };
struct iphdr { u8 vihl, tos; u16 tot, id, fr; u8 ttl, protocol; u16 check; __be32 saddr, daddr; };
struct in6_addr_ { u8 b[16]; };
struct ipv6hdr { u32 vtf; u16 plen; u8 nexthdr, hop_limit; struct in6_addr_ saddr, daddr; };
struct sk_buff { struct ethhdr eth; u8 net[40] __attribute__((aligned(8))); };
struct net_device { int ifindex; unsigned int flags, mtu; };
struct br_ip { union { __be32 ip4; struct in6_addr_ ip6; } src; union { __be32 ip4; struct in6_addr_ ip6; u8 mac_addr[6]; } dst; __be16 proto; u16 vid; };
struct br_ip_list { struct list_head list; struct br_ip addr; };
static int skb_network_offset(const struct sk_buff *s) { (void)s; return 0; }
static const struct ethhdr *eth_hdr(const struct sk_buff *s) { return &s->eth; }
static const void *skb_header_pointer(const struct sk_buff *s, int o, int n, void *b) { (void)n; (void)b; return s->net + o; }
static bool ipv4_is_multicast(__be32 a) { return (ntohl(a) >> 28) == 0xe; }
static bool ipv6_addr_is_multicast(const struct in6_addr_ *a) { return a->b[0] == 0xff; }
static bool ipv6_addr_any(const struct in6_addr_ *a) { static const u8 z[16]; return !memcmp(a, z, 16); }
static void ip_eth_mc_map(__be32 a, u8 *m) { u32 h = ntohl(a); m[0] = 1; m[1] = 0; m[2] = 0x5e; m[3] = h >> 16 & 0x7f; m[4] = h >> 8; m[5] = h; }
static void ipv6_eth_mc_map(const struct in6_addr_ *a, u8 *m) { m[0] = m[1] = 0x33; memcpy(m + 2, a->b + 12, 4); }
static bool ether_addr_equal(const u8 *a, const u8 *b) { return !memcmp(a, b, 6); }
static void ether_addr_copy(u8 *d, const u8 *s) { memcpy(d, s, 6); }
static bool is_valid_ether_addr(const u8 *a) { static const u8 z[6]; return !(a[0] & 1) && memcmp(a, z, 6); }
static u16 get_unaligned_be16(const u8 *p) { return p[0] << 8 | p[1]; }
enum fdo_l2_mc_op { FDO_L2_MC_ADD, FDO_L2_MC_DEL, FDO_L2_MC_FORGET };
/* ---- the bridge: DEV[0] is the bridge, DEV[1..N] its ports ---- */
#define N 11
static struct net_device DEV[N + 1];
static struct { struct br_ip ip; int port; } mdb[32];
static unsigned int n_mdb, n_ports = 4;
static unsigned long jiffies = 1000;
static bool init_net, filtering, mc_on = true, punt = true, snoop = true, querier = true, host, router, vif, fdb_ok = true, base = true, armed = true;
static int router_port, bad_port, qdisc_port, m2u_port, untag_port, kicks, adds, dels, forgets, hw_rc, pins;
static u16 pvid[N + 1];
static struct fman_pcd_mc_member last[8]; static int last_oif[8]; static unsigned int last_n; static u8 last_key[16];
static struct net_device *__dev_get_by_index(bool *n, int i) { (void)n; return i >= 1 && i <= N + 1 && DEV[i - 1].ifindex ? &DEV[i - 1] : NULL; }
static struct net_device *netdev_master_upper_dev_get_rcu(struct net_device *d) { (void)d; return &DEV[0]; }
static bool netif_is_bridge_master(struct net_device *d) { return d == &DEV[0]; }
#define netdev_for_each_lower_dev(br, d, it) for ((void)it, d = &DEV[1]; d <= &DEV[n_ports]; d++)
#define netdev_for_each_upper_dev_rcu(br, d, it) for ((void)it, d = NULL; d; d++)
static bool br_vlan_enabled(struct net_device *b) { (void)b; return filtering; }
static int br_vlan_get_pvid_rcu(struct net_device *d, u16 *v) { *v = pvid[d - DEV]; return 0; }
static bool br_multicast_router(struct net_device *b) { (void)b; return router; }
static bool br_multicast_enabled(struct net_device *b) { (void)b; return snoop; }
static bool br_multicast_has_querier_anywhere(struct net_device *d, int p) { (void)d; (void)p; return querier; }
static bool br_multicast_has_router_adjacent(struct net_device *d, int p) { (void)p; return router_port && d != &DEV[router_port]; }
static struct net_device *br_fdb_find_port(struct net_device *b, const u8 *a, u16 v) { (void)b; (void)a; (void)v; return fdb_ok ? &DEV[1] : &DEV[2]; }
static bool br_port_flag_is_set(struct net_device *d, int f) { (void)f; return d == &DEV[m2u_port] && m2u_port; }
static int br_multicast_list_adjacent(struct net_device *d, struct list_head *h)
{
	int n = 0;
	for (unsigned int i = 0; i < n_mdb; i++) {
		struct br_ip_list *e;
		if (&DEV[mdb[i].port] == d) continue;
		e = malloc(sizeof(*e)); e->addr = mdb[i].ip;
		e->list.next = h->next; e->list.prev = h; h->next->prev = &e->list; h->next = &e->list; n++;
	}
	return n;
}
bool fdo_mc_enabled(void) { return mc_on; }
static bool fenced;
bool fdo_flow_policy_admission_fenced(void) { return fenced; }
bool fdo_mc_host_member(struct net_device *d, const struct fdo_mc_key *k) { (void)d; (void)k; return host; }
bool fdo_bridge_member_ok(struct net_device *d, struct net_device *b, u8 *p) { (void)b; *p = d - DEV; return !(bad_port && d == &DEV[bad_port]); }
bool fdo_bridge_vid(struct net_device *b, struct net_device *in, u16 tci, u16 *v) { (void)b; *v = !filtering ? 0 : tci ? tci : pvid[in - DEV]; return !filtering || *v; }
bool fdo_bridge_vlan_ok(struct net_device *in, struct net_device *o, u16 v, u16 t, bool *tag) { (void)in; (void)v; (void)t; *tag = o != &DEV[untag_port]; return true; }
bool fdo_bridge_in_has_vif(struct net_device *in, u16 t) { (void)in; return t && vif; }
bool fdo_bridge_mc_base_ok(struct net_device *b, struct net_device *in, u8 f, u8 *p) { (void)b; (void)f; *p = in - DEV; return base; }
void fdo_bridge_mc_kick(unsigned long d) { (void)d; kicks++; }
bool fdo_hw_port_ttl_punt(u8 p) { (void)p; return punt; }
static int dscp_port;
bool dpaa_ceetm_dscp_map_active(struct net_device *d) { return dscp_port && d == &DEV[dscp_port]; }
bool fdo_hw_dev_has_soft_qdisc(int i) { return qdisc_port && i == DEV[qdisc_port].ifindex; }
int fdo_hw_oif_fqid_cached(int i, u32 *q) { *q = 0x100 + i; return 0; }
bool fdo_hw_bridge_vlan_armed_port(u8 p) { (void)p; return armed; }
bool fdo_vlan_push_only_enabled(void) { return true; }
void fdo_bridge_key(u8 *k, const u8 *d, const u8 *s, u16 t, __be16 e) { memcpy(k, d, 6); memcpy(k + 6, s, 6); k[12] = t >> 8; k[13] = t; memcpy(k + 14, &e, 2); }
static u64 fman_pcd_fe_alloc_token(void) { return 42; }
static bool try_module_get(int m) { (void)m; pins++; return true; }
static void module_put(int m) { (void)m; assert(pins-- > 0); }
int fdo_hw_l2_mc_root(u8 port, const u8 *key, const struct fman_pcd_mc_member *m, const int *oif, unsigned int n, u64 t, enum fdo_l2_mc_op op)
{
	assert(t == 42 && n && port == 1);
	if (op == FDO_L2_MC_FORGET) { forgets++; return 0; }
	if (op == FDO_L2_MC_DEL) { dels += !hw_rc; return hw_rc; }
	if (hw_rc) return hw_rc;
	assert(!fman_pcd_mc_members_check(m, n));
	memcpy(last, m, n * sizeof(*m)); memcpy(last_oif, oif, n * sizeof(*oif)); last_n = n; memcpy(last_key, key, 16); adds++;
	return 0;
}
%(code)s
static const u8 SA[6] = { 2, 1, 1, 1, 1, 1 };
static void join(const char *g, int port, u16 vid, const char *src)
{ mdb[n_mdb].ip = (struct br_ip){ .dst.ip4 = inet_addr(g), .proto = htons(ETH_P_IP), .vid = vid, .src.ip4 = src ? inet_addr(src) : 0 }; mdb[n_mdb++].port = port; }
static void copy(const char *g, int out, u16 tci, u8 ttl)
{
	struct sk_buff s = { .eth.h_proto = htons(ETH_P_IP) };
	struct iphdr ip = { .vihl = 0x45, .ttl = ttl, .protocol = 17, .daddr = inet_addr(g) };
	memcpy(s.eth.h_source, SA, 6); ip_eth_mc_map(ip.daddr, s.eth.h_dest); memcpy(s.net, &ip, sizeof(ip));
	fdo_bridge_mc_learn(&s, &DEV[1], &DEV[out], tci);
}
static u8 state(void) { return fdo_brmc[0].state; }
static void settle(void) { jiffies += FDO_BRMC_SETTLE; fdo_bridge_mc_reconcile(); }
static void reset(void)
{
	memset(fdo_brmc, 0, sizeof(fdo_brmc)); n_mdb = 0; pins = 0;
	join("239.1.1.1", 2, 0, NULL); join("239.1.1.1", 3, 0, NULL);
}
static void stream(void) { copy("239.1.1.1", 2, 0, 9); copy("239.1.1.1", 3, 0, 9); }
/* A condition that keeps the group in software, and that withdraws a live root. */
#define HOLD(set, clear) do { \
	int a = adds, d = dels; \
	reset(); set; stream(); settle(); assert(adds == a && state() == FDO_BRMC_FAILED); clear; \
	reset(); stream(); settle(); assert(adds == a + 1 && state() == FDO_BRMC_INSTALLED); \
	set; fdo_bridge_mc_reconcile(); assert(dels == d + 1 && state() == FDO_BRMC_FREE && !pins); clear; \
} while (0)
int main(void)
{
	bool j[4];
	int i;

	for (i = 0; i <= N; i++) DEV[i] = (struct net_device){ .ifindex = i + 1, .mtu = 1500 };
	/* Membership from the "everyone but me" counts. */
	assert(fdo_bridge_mc_members((int[]){ 2, 1, 1, 2 }, 4, j) == 2 && !j[0] && j[1] && j[2] && !j[3]);
	assert(fdo_bridge_mc_members((int[]){ 0, 0, 0 }, 3, j) == 0);
	assert(fdo_bridge_mc_members((int[]){ 2, 1, 1, 1 }, 4, j) == -1);	/* changed meanwhile */
	assert(fdo_bridge_mc_members((int[]){ 2, 0, 2 }, 3, j) == -1);	/* one port twice */
	assert(fdo_bridge_mc_members((int[]){ 1, -1 }, 2, j) == -1 && fdo_bridge_mc_members((int[]){ 0 }, 1, j) == -1);

	/* Installed once every copy had time to be seen; the sender's MAC stays. */
	reset(); stream();
	assert(state() == FDO_BRMC_PENDING && fdo_bridge_mc_reconcile() && !adds);
	settle();
	assert(adds == 1 && pins == 1 && last_n == 2 && last_oif[0] == 3 && last_oif[1] == 4);
	assert(!memcmp(last[0].src, SA, 6) && last[0].dst[0] == 1 && !last[0].vlan_tci && last[0].eth_type == 0x0800);
	fdo_bridge_mc_reconcile(); assert(adds == 1 && !dels);	/* stable */
	/* A join or a leave withdraws it, and the next packets teach the new set. */
	join("239.1.1.1", 4, 0, NULL); fdo_bridge_mc_reconcile();
	assert(dels == 1 && state() == FDO_BRMC_FREE);
	stream(); copy("239.1.1.1", 4, 0, 9); settle(); assert(adds == 2 && last_n == 3);

	/* Seen and joined must be the same set. */
	reset(); copy("239.1.1.1", 2, 0, 9); settle(); assert(state() == FDO_BRMC_FAILED);	/* filtered */
	reset(); stream(); copy("239.1.1.1", 4, 0, 9); settle(); assert(state() == FDO_BRMC_FAILED);	/* flooded */
	copy("239.1.1.1", 2, 0, 9); assert(state() == FDO_BRMC_FAILED);	/* not again at once */
	jiffies += FDO_BRMC_RETRY + 1; stream(); settle(); assert(state() == FDO_BRMC_INSTALLED);
	/* Never learnt: an expiring packet (IGMP, MLD), a priority tag, the option off. */
	reset(); copy("239.1.1.1", 2, 0, 1); copy("239.1.1.1", 2, 0xa000, 9);
	mc_on = false; stream(); mc_on = true; assert(state() == FDO_BRMC_FREE);
	/* Nor a group whose MAC the router's own protocols use. */
	reset(); copy("224.0.0.5", 2, 0, 9); copy("224.128.0.5", 2, 0, 9); copy("239.0.0.5", 2, 0, 9);
	assert(state() == FDO_BRMC_FREE);
	{
		static const u8 ctl[][6] = { { 0x33, 0x33, 0, 0, 0, 1 }, { 0x33, 0x33, 0, 1, 0, 2 }, { 0x33, 0x33, 0xff, 1, 2, 3 } };
		static const u8 ok6[6] = { 0x33, 0x33, 0, 1, 2, 3 }, ok4[6] = { 1, 0, 0x5e, 0, 1, 1 };
		for (i = 0; i < 3; i++) assert(fdo_brmc_control_mac(ctl[i]));
		assert(!fdo_brmc_control_mac(ok6) && !fdo_brmc_control_mac(ok4));
	}
	/* Nor behind the policy fence, or from a packet held across a revocation. */
	reset(); fenced = true; stream(); fenced = false; assert(state() == FDO_BRMC_FREE);
	stream(); assert(state() == FDO_BRMC_PENDING);
	fdo_bridge_mc_unlearn(); assert(state() == FDO_BRMC_FREE);
	stream(); assert(state() == FDO_BRMC_FREE);
	jiffies += FDO_BRMC_HOLD + 2; stream(); settle(); assert(state() == FDO_BRMC_INSTALLED);
	/* Two groups of one sender on one MAC. */
	reset(); stream(); copy("238.129.1.1", 2, 0, 9); settle(); assert(state() == FDO_BRMC_FAILED);

	HOLD(punt = false, punt = true);
	HOLD(snoop = false, snoop = true);
	HOLD(querier = false, querier = true);
	HOLD(host = true, host = false);
	HOLD(router = true, router = false);
	HOLD(router_port = 4, router_port = 0);
	HOLD(DEV[0].flags = IFF_PROMISC, DEV[0].flags = 0);
	HOLD(DEV[0].flags = IFF_ALLMULTI, DEV[0].flags = 0);
	HOLD(fdb_ok = false, fdb_ok = true);
	HOLD(base = false, base = true);
	HOLD(bad_port = 3, bad_port = 0);
	HOLD(qdisc_port = 3, qdisc_port = 0);
	HOLD(dscp_port = 3, dscp_port = 0);
	HOLD(m2u_port = 3, m2u_port = 0);
	HOLD(DEV[3].mtu = 1400, DEV[3].mtu = 1500);
	HOLD(join("238.129.1.1", 4, 0, NULL), n_mdb = 0);	/* the same MAC */
	HOLD(join("239.1.1.1", 4, 0, "10.0.0.1"), n_mdb = 0);	/* (S,G) */

	/* The ingress may be a member itself; it gets no copy back. */
	reset(); join("239.1.1.1", 1, 0, NULL); stream(); settle(); assert(state() == FDO_BRMC_INSTALLED && last_n == 2);
	/* Eight members fit, nine do not. */
	n_ports = 10;
	for (int k = 9; k <= 10; k++) {
		reset(); n_mdb = 0;
		for (i = 2; i <= k; i++) { join("239.1.1.1", i, 0, NULL); copy("239.1.1.1", i, 0, 9); }
		settle(); assert(state() == (k == 9 ? FDO_BRMC_INSTALLED : FDO_BRMC_FAILED));
	}
	n_ports = 4;

	/* VLAN filtering: untagged on the access ingress, tagged or not per port. */
	filtering = true; pvid[1] = pvid[3] = 20; pvid[2] = 1; untag_port = 3;
	reset(); n_mdb = 0; join("239.1.1.1", 2, 20, NULL); join("239.1.1.1", 3, 20, NULL); join("239.1.1.1", 4, 30, NULL);
	copy("239.1.1.1", 2, 20, 9); copy("239.1.1.1", 3, 0, 9); settle();
	assert(state() == FDO_BRMC_INSTALLED && last[0].vlan_tci == 20 && !last[1].vlan_tci && !last_key[13]);
	i = dels; assert(!fdo_bridge_mc_withdraw(0xff, 0, true) && dels == i + 1);	/* vlan_offload=0 */
	pvid[1] = 1; reset(); n_mdb = 0; join("239.1.1.1", 2, 20, NULL);
	copy("239.1.1.1", 2, 20, 9); settle(); assert(last_key[13] == 20 && last[0].vlan_tci == 20);	/* trunk to trunk */
	armed = false; fdo_bridge_mc_reconcile(); assert(state() == FDO_BRMC_FREE); armed = true;
	filtering = false; untag_port = 0;

	/* Port events: by ingress port, by member, by sender port; others stay. */
	for (i = 0; i < 3; i++) {
		reset(); stream(); settle(); int d = dels;
		assert(!fdo_bridge_mc_withdraw(0x55, 0, false) && !fdo_bridge_mc_withdraw(0xff, 0, true) && dels == d);
		assert(!fdo_bridge_mc_withdraw(i ? 0xff : 1, i == 1 ? DEV[3].ifindex : i == 2 ? DEV[1].ifindex : 0, false) && dels == d + 1);
	}
	/* A failed delete vetoes, stays ours and is tried again. */
	reset(); stream(); settle(); hw_rc = -EIO;
	assert(fdo_bridge_mc_withdraw(1, 0, false) == -EBUSY && state() == FDO_BRMC_UNSETTLED && pins == 1);
	stream(); assert(state() == FDO_BRMC_UNSETTLED);
	hw_rc = 0; fdo_bridge_mc_reconcile(); assert(state() == FDO_BRMC_FREE && !pins);
	hw_rc = -EBUSY; stream(); settle(); assert(state() == FDO_BRMC_FAILED && !pins); hw_rc = 0;
	/* The port went away with its table: only the queue uses are returned. */
	reset(); stream(); settle(); i = dels; fdo_bridge_mc_forget(1); fdo_bridge_mc_reconcile();
	assert(dels == i && forgets == 1 && state() == FDO_BRMC_FREE && !pins);
	/* A full table refuses quietly. */
	reset(); for (i = 0; i < FDO_BRMC_ROOTS + 3; i++) { char g[20]; snprintf(g, sizeof(g), "239.2.%%d.1", i); copy(g, 2, 0, 9); }
	assert(!fdo_brmc_lock);
	puts("ok");
	return 0;
}
"""


def test_bridged_groups(tmp_path):
    code = (FDO / "fdo_bridge_mc.c").read_text()
    code = re.sub(r"^#include[^\n]*\n", "", code, flags=re.M)
    text = MOCK.replace("%(code)s", code).replace("%%d", "%d")
    assert _run(tmp_path, "brmc", text, INC, FDO / "include") == "ok\n"


def test_wiring():
    br = (FDO / "fdo_bridge.c").read_text()
    hook = br[br.index("static unsigned int fdo_bridge_hook("):]
    hook = hook[:hook.index("\n}\n")]
    # A copy to a port without offload still counts as seen.
    assert hook.index("fdo_bridge_mc_learn(") < hook.index("fdo_hw_dev_port(state->out")
    for fn in ("static int fdo_bridge_flush(", "int fdo_bridge_dev_quiesce("):
        body = br[br.index(fn):]
        assert "fdo_bridge_mc_withdraw(" in body[:body.index("\n}\n")], fn
    for ev in ("SWITCHDEV_ATTR_ID_PORT_MROUTER", "SWITCHDEV_ATTR_ID_BRIDGE_MC_DISABLED",
               "SWITCHDEV_OBJ_ID_PORT_MDB", "SWITCHDEV_OBJ_ID_HOST_MDB"):
        assert ev in br
    assert "fdo_bridge_mc.o" in (FDO / "Kbuild").read_text()
    hw = (FDO / "fdo_hw.c").read_text()
    body = hw[hw.index("int fdo_hw_l2_mc_root("):]
    body = body[:body.index("\n}\n")]
    # Every member's TX FQ is held before the chain can reach it, and released after.
    assert body.index("fdo_hw_l2_fq_get_locked(") < body.index("fman_pcd_fe_mc_root_add(")
    assert body.index("fman_pcd_fe_class_flow_del_identified(") < body.index("fdo_hw_l2_fq_put_locked(")
