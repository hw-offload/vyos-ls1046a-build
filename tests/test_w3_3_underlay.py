"""W3-3: a tunnel over a VLAN device, a bridge or a PPPoE session.

The kernel (patch 4101) describes the way from the outer route's device to the
port in the flow rule, and fdo.ko walks it again before it trusts the rule. Both
functions run here over the same paths and have to agree.
"""
import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.host
ROOT = Path(__file__).resolve().parents[1]
FDO = ROOT / "kernel/fdo/oot-modules/fdo"
PATCH = ROOT / "kernel/common/patches/fixes/4101-nf-flow-offload-tunnel-underlay.patch"

HARNESS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint16_t __be16;
#define KERNEL_VERSION(a, b, c) (((a) << 16) + ((b) << 8) + (c))
#define LINUX_VERSION_CODE %(version)s
#define htons(x) ((u16)((((x) & 0xff) << 8) | (((x) >> 8) & 0xff)))
#define ETH_ALEN 6
#define ARPHRD_ETHER 1
#define ARPHRD_PPP 512
#define ETH_P_8021Q 0x8100
#define ETH_P_8021AD 0x88a8
#define ETH_P_PPP_SES 0x8864
#define VLAN_VID_MASK 0xfff
#define NF_FLOW_TABLE_ENCAP_MAX 2
#define fallthrough __attribute__((fallthrough))
enum { DEV_PATH_ETHERNET, DEV_PATH_VLAN, DEV_PATH_BRIDGE, DEV_PATH_PPPOE, DEV_PATH_DSA };
enum { DEV_PATH_BR_VLAN_KEEP, DEV_PATH_BR_VLAN_TAG, DEV_PATH_BR_VLAN_UNTAG, DEV_PATH_BR_VLAN_UNTAG_HW };
struct net_device { int ifindex, type; u8 dev_addr[6]; bool vlan, brport, slave; };
struct net_device_path { int type; const struct net_device *dev;
	struct { u16 id; __be16 proto; u8 h_dest[6]; } encap;
	struct { int vlan_mode; u16 vlan_id; __be16 vlan_proto; } bridge; };
struct net_device_path_stack { int num_paths; struct net_device_path path[5]; };
static struct net_device_path_stack live; static int walk_rc;
static int held;
#if LINUX_VERSION_CODE >= KERNEL_VERSION(7, 3, 0)
struct net_device_path_ctx { const struct net_device *dev; u8 daddr[6]; };
static int dev_fill_forward_path(struct net_device_path_ctx *c, struct net_device_path_stack *s)
{ (void)c; *s = live; held += !walk_rc; return walk_rc; }
static void dev_fill_forward_path_release(struct net_device_path_stack *s) { (void)s; held--; }
#else
static int dev_fill_forward_path(const struct net_device *d, const u8 *a, struct net_device_path_stack *s)
{ (void)d; (void)a; *s = live; return walk_rc; }
#endif
static void ether_addr_copy(u8 *d, const u8 *s) { memcpy(d, s, 6); }
static bool is_zero_ether_addr(const u8 *a) { static const u8 z[6]; return !memcmp(a, z, 6); }
static bool is_valid_ether_addr(const u8 *a) { return !(a[0] & 1) && !is_zero_ether_addr(a); }
static bool is_vlan_dev(const struct net_device *d) { return d->vlan; }
static bool netif_is_bond_slave(const struct net_device *d) { return d->slave; }
static bool netif_is_bridge_port(const struct net_device *d) { return d->brport; }
static struct net_device port = { 5, ARPHRD_ETHER, { 2, 0, 0, 0, 0, 5 }, 0, 0, 0 };
static struct net_device vlan = { 6, ARPHRD_ETHER, { 2, 0, 0, 0, 0, 6 }, 1, 0, 0 };
static struct net_device br = { 7, ARPHRD_ETHER, { 2, 0, 0, 0, 0, 7 }, 0, 0, 0 };
static struct net_device ppp = { 8, ARPHRD_PPP, { 0 }, 0, 0, 0 };
#define dev_net(d) ((void)(d), NULL)
static struct net_device *dev_get_by_index_rcu(void *n, int i)
{ (void)n; return i == port.ifindex ? &port : NULL; }
struct nf_flow_rule_tunnel { u8 h_dest[6], h_source[6]; u8 encap_num;
	struct { u16 id; __be16 proto; } encap[NF_FLOW_TABLE_ENCAP_MAX]; };
%(link)s
%(kernel)s
%(driver)s
#define PPP { .type = DEV_PATH_PPPOE, .dev = &ppp, .encap = { 77, htons(ETH_P_PPP_SES), { 2, 9, 9, 9, 9, 9 } } }
#define VLAN(v, p) { .type = DEV_PATH_VLAN, .dev = &vlan, .encap = { v, htons(p), { 0 } } }
#define BR(m, v) { .type = DEV_PATH_BRIDGE, .dev = &br, .bridge = { m, v, htons(ETH_P_8021Q) } }
#define ETH { .type = DEV_PATH_ETHERNET, .dev = &port }
enum { NO, OK, KERNEL_ONLY };
static const struct { const char *name; int ok; u16 vid, sid; u8 src; struct net_device_path p[5]; } t[] = {
	{ "port", OK, 0, 0, 5, { ETH } },
	{ "vlan", OK, 100, 0, 6, { VLAN(100, ETH_P_8021Q), ETH } },
	{ "session", OK, 0, 77, 5, { PPP, ETH } },
	{ "session over vlan", OK, 100, 77, 6, { PPP, VLAN(100, ETH_P_8021Q), ETH } },
	{ "bridge", OK, 0, 0, 7, { BR(DEV_PATH_BR_VLAN_KEEP, 0), ETH } },
	{ "session over bridge", OK, 0, 77, 7, { PPP, BR(DEV_PATH_BR_VLAN_KEEP, 0), ETH } },
	{ "bridge trunk pvid", OK, 30, 0, 7, { BR(DEV_PATH_BR_VLAN_TAG, 30), ETH } },
	{ "vif of a bridge, trunk", OK, 30, 0, 6, { VLAN(30, ETH_P_8021Q), BR(DEV_PATH_BR_VLAN_KEEP, 0), ETH } },
	{ "vif of a bridge, access", OK, 0, 0, 6, { VLAN(30, ETH_P_8021Q), BR(DEV_PATH_BR_VLAN_UNTAG, 0), ETH } },
	/* one tag fits the strip key: the driver refuses what the rule can say */
	{ "qinq", KERNEL_ONLY, 0, 0, 0, { VLAN(1, ETH_P_8021Q), VLAN(2, ETH_P_8021Q), ETH } },
	{ "s-tag", KERNEL_ONLY, 0, 0, 0, { VLAN(1, ETH_P_8021AD), ETH } },
	{ "session, pvid", KERNEL_ONLY, 0, 0, 0, { PPP, BR(DEV_PATH_BR_VLAN_TAG, 30), ETH } },
	{ "session over qinq", NO, 0, 0, 0, { PPP, VLAN(1, ETH_P_8021Q), VLAN(2, ETH_P_8021Q), ETH } },
	{ "untag nothing", NO, 0, 0, 0, { BR(DEV_PATH_BR_VLAN_UNTAG, 0), ETH } },
	{ "hw untag", NO, 0, 0, 0, { VLAN(1, ETH_P_8021Q), BR(DEV_PATH_BR_VLAN_UNTAG_HW, 0), ETH } },
	{ "dsa", NO, 0, 0, 0, { { .type = DEV_PATH_DSA, .dev = &port }, ETH } },
	{ "no device", NO, 0, 0, 0, { { .type = DEV_PATH_ETHERNET } } },
	{ "no port", NO, 0, 0, 0, { VLAN(1, ETH_P_8021Q) } },
};
int main(void)
{
	static const u8 nh[6] = { 2, 8, 8, 8, 8, 8 }, ac[6] = { 2, 9, 9, 9, 9, 9 }, none[6];
	struct fdo_tnl_link l;

	for (unsigned int i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
		struct nf_flow_rule_tunnel k = { 0 };
		struct net_device *d;
		const u8 *to = t[i].sid ? ac : nh;
		u16 vid = 0, sid = 0;
		bool ok;

		port.brport = false;
		memset(&live, 0, sizeof(live));
		for (; live.num_paths < 5 && (t[i].p[live.num_paths].dev || !live.num_paths); live.num_paths++) {
			live.path[live.num_paths] = t[i].p[live.num_paths];
			port.brport |= t[i].p[live.num_paths].type == DEV_PATH_BRIDGE;
		}
		/* a PPP device has no neighbour: zero in, the concentrator out */
		memcpy(k.h_dest, t[i].sid ? none : nh, 6);
		d = flow_offload_tunnel_underlay(&br, &k);
		for (int n = 0; n < k.encap_num; n++)
			*(k.encap[n].proto == htons(ETH_P_PPP_SES) ? &sid : &vid) = k.encap[n].id;
		ok = fdo_tnl_link_rcu(&br, t[i].sid ? none : nh, &l);
		printf("%%s: kernel %%d driver %%d\n", t[i].name, !!d, ok);
		fflush(stdout);
		assert(!!d == (t[i].ok != NO) && ok == (t[i].ok == OK));
		if (!ok)
			continue;
		assert(d == &port && l.port == &port);
		assert(vid == t[i].vid && sid == t[i].sid && l.vid == vid && l.sid == sid);
		assert(l.session_ifindex == (sid ? ppp.ifindex : 0));
		assert(k.h_source[5] == t[i].src && !memcmp(k.h_source, l.h_source, 6));
		assert(!memcmp(k.h_dest, to, 6) && !memcmp(l.h_dest, to, 6));
		/* a bridge member the path did not come through, or a bond's */
		port.brport ^= true;
		assert(!fdo_tnl_link_rcu(&br, nh, &l));
		port.brport ^= true;
		port.slave = true;
		assert(!fdo_tnl_link_rcu(&br, nh, &l));
		port.slave = false;
	}
	walk_rc = -1;
	assert(!fdo_tnl_link_rcu(&br, nh, &l));
	assert(!held);
	return 0;
}
"""


def _function(text: str, name: str) -> str:
    m = re.search(rf"^static [^;{{]*\b{name}\([^;{{]*\)\n\{{.*?^\}}\n", text, re.M | re.S)
    assert m, f"missing {name}"
    return m[0]


def test_kernel_and_driver_see_the_same_underlay(tmp_path):
    drv = (FDO / "fdo_flow_offload.c").read_text()
    added = "".join(line[1:] + "\n" for line in PATCH.read_text().splitlines()
                    if line.startswith("+") and not line.startswith("+++"))
    link = re.search(r"^struct fdo_tnl_link \{.*?^\};\n",
                     (FDO / "include/fdo_internal.h").read_text(), re.M | re.S)
    assert link
    src = tmp_path / "u.c"
    src.write_text(HARNESS % {
        "link": link[0],
        # the two channels' kernels differ in this call
        "version": "KERNEL_VERSION(7, 4, 0)" if "dev_fill_forward_path_release" in added
                   else "KERNEL_VERSION(6, 18, 0)",
        "kernel": _function(added, "flow_offload_tunnel_walk") +
                  _function(added, "flow_offload_tunnel_underlay"),
        "driver": _function(drv, "fdo_tnl_link_walk") + _function(drv, "fdo_tnl_link_rcu")})
    exe = tmp_path / "u"
    subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror",
                    "-Wno-missing-field-initializers", "-fsanitize=address,undefined",
                    "-fno-sanitize-recover=all", src, "-o", exe], check=True)
    run = subprocess.run([exe], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr


def test_replace_uses_the_underlay():
    drv = (FDO / "fdo_flow_offload.c").read_text()
    gate = _function(drv, "fdo_tnl_replace_gate")
    rep = _function(drv, "fdo_flow_offload_replace")
    # the size rule takes the MTU of the device the outer packet leaves by
    assert re.search(r"lower_mtu = min_t\(unsigned int, path->mtu,\s+READ_ONCE\(lower->mtu\)\);", gate)
    assert gate.count("lower_mtu, hdr_len)") == 2
    # decap: the outer tag and session are key bytes and come off
    assert "key->vlan_ingress_vid = ul.vid;" in gate
    assert "key->vlan_edit_flags |= FDO_VLANF_POP;" in gate
    assert gate.count("fdo_tnl_set_session(key, &ul);") == 2
    # the tunnel's session then counts as the flow's own: epoch, flush, stats
    block = rep[rep.index("if (rc && key.pppoe_session.sid) {"):]
    block = block[:block.index("\n\t}\n")]
    assert "pppoe = tnl_encap ? FDO_PPPOE_ENCAP : FDO_PPPOE_DECAP;" in block
    assert "!fdo_pppoe_path_current(&key)" in block
    assert rep.index("if (rc && pppoe) {") < rep.index("if (rc && key.pppoe_session.sid) {")
    # the next hop is looked up where the outer route leaves, not on the port
    assert "tnl_path.dev_ifindex != egress_dev->ifindex" in rep


def test_patch_is_staged_after_the_one_it_changes():
    setup = (ROOT / "bin/ci-setup-kernel.sh").read_text()
    assert setup.index("4100-nf-flow-offload-xfrm-interface.patch") < setup.index(PATCH.name)
