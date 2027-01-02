"""W3-3 decap: the strip classes' life on a port, and when records may use them.

Runs the class and punt functions of fdo_hw.c against a mock FMan that enforces
F-366's rules: a program only selects a class that is there, a class cannot go
while a program selects it or a record is in it, and it refuses ETH/UDP classes.
"""
import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.host
ROOT = Path(__file__).resolve().parents[1]
FDO = ROOT / "kernel/fdo/oot-modules/fdo"

HARNESS = r"""
#include <assert.h>
#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define U32_MAX 0xffffffffu
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define fdo_pr_warn(...) ((void)0)
#define fdo_pr_info(...) ((void)0)
#define pr_warn_ratelimited(...) ((void)0)
#define FMAN_PCD_PUNT_TCP_CTL 1u
#define FMAN_PCD_PUNT_TTL 2u
#define FMAN_PCD_PUNT_TRANSIT 4u
#define FMAN_PCD_PUNT_TRANSIT_ESP 8u
#define FMAN_PCD_PUNT_DECAP 16u
#define FMAN_PCD_FE_CLASS_NO_HXS 0xffU
#define FMAN_PCD_FE_PROFILE_ROUTED 1
#define FDO_FE_KEY_SIZE_TNL 50
#define FDO_HW_MAX_PORTS 1
struct mutex { bool held; };
static void mutex_lock(struct mutex *m) { assert(!m->held); m->held = true; }
static void mutex_unlock(struct mutex *m) { assert(m->held); m->held = false; }
struct fman_pcd_fe_class_cfg { u8 tnl_decap, hxs_slot, key_size; u32 hash_mask; bool custom_gec; u32 gec[8]; };
struct fdo_hw_port { bool in_use, offload_engaged, fe_retained, teardown_in_progress;
	int engaged_profile; u8 port_id, g4_udp_class, g4_esp_class, g4_esp_claims, l2_class, tnl_class[2];
	u32 punt_mask; };
struct fdo_hw_pcd { void *fman; struct mutex lock; struct fdo_hw_port port[FDO_HW_MAX_PORTS]; };
static struct fdo_hw_pcd hw, *fdo_hw_pcd_inst = &hw;
static bool tnl_on, fdo_transit_offload, fdo_tcp_ctl_punt = true, fdo_ttl_punt = true;
static bool fdo_tnl_enabled(void) { return tnl_on; }
static u32 hw_mask; static int records, punt_rc; static bool rows[3]; static int fail_mode;
static int fman_pcd_ctl_punt_set(void *fm, u8 id, u32 mask);
static u32 fman_pcd_ctl_punt_get(void *fm, u8 id)
{
	(void)fm; (void)id;
	return hw_mask & (rows[1] && rows[2] ? ~0u : ~FMAN_PCD_PUNT_DECAP);
}
static int fman_pcd_fe_class_attach(void *fm, u8 id, const struct fman_pcd_fe_class_cfg *c, u8 *idx)
{
	(void)fm; (void)id;
	assert(hw.lock.held && c->hxs_slot == 0xff && c->key_size == 50 && !rows[c->tnl_decap]);
	if (c->tnl_decap == fail_mode)
		return -ENOMEM;
	rows[c->tnl_decap] = true;
	*idx = c->tnl_decap;
	return 0;
}
static int fman_pcd_fe_class_detach(void *fm, u8 id, u8 idx)
{
	(void)fm; (void)id;
	if ((hw_mask & FMAN_PCD_PUNT_DECAP) || records)
		return -EBUSY;
	assert(rows[idx]);
	rows[idx] = false;
	return 0;
}
%(code)s
static int fman_pcd_ctl_punt_set(void *fm, u8 id, u32 mask)
{
	(void)fm;
	/* no record may be published while the program changes */
	assert(!fdo_hw_get_tnl_class(id, 1) && !fdo_hw_get_tnl_class(id, 2));
	if (punt_rc)
		return punt_rc;
	hw_mask = mask;
	return 0;
}
static bool open_(void) { return fdo_hw_get_tnl_class(0x10, 1) == 1 && fdo_hw_get_tnl_class(0x10, 2) == 2; }
static bool closed(void) { return !fdo_hw_get_tnl_class(0x10, 1) && !fdo_hw_get_tnl_class(0x10, 2); }
int main(void)
{
	struct fdo_hw_port *p = &hw.port[0];

	hw.fman = &hw;
	*p = (struct fdo_hw_port){ .in_use = true, .offload_engaged = true, .engaged_profile = 1, .port_id = 0x10 };
	/* Off: no class, the mask of before. */
	fdo_hw_tnl_resync();
	assert(!rows[1] && !rows[2] && closed() && !(fdo_hw_punt_wanted(p) & 16));
	/* On: both classes, then the program, then records. */
	tnl_on = true;
	fdo_hw_tnl_resync();
	assert(rows[1] && rows[2] && hw_mask == 19 && open_() && !hw.lock.held);
	assert(!fdo_hw_get_tnl_class(0x10, 0) && !fdo_hw_get_tnl_class(0x10, 3) && !fdo_hw_get_tnl_class(0x40, 1));
	/* Without the TTL punt an expiring carried packet would be dropped. */
	fdo_ttl_punt = false;
	mutex_lock(&hw.lock); assert(!fdo_hw_punt_apply(&hw, p, fdo_hw_punt_wanted(p))); mutex_unlock(&hw.lock);
	assert(hw_mask == 1 && closed());
	fdo_ttl_punt = true;
	mutex_lock(&hw.lock); assert(!fdo_hw_punt_apply(&hw, p, fdo_hw_punt_wanted(p))); mutex_unlock(&hw.lock);
	assert(open_());
	/* Turning it off with a record left: nothing new, the class stays. */
	tnl_on = false; records = 1;
	fdo_hw_tnl_resync();
	assert(closed() && rows[1] && rows[2] && !p->fe_retained && hw_mask == 3);
	records = 0;
	fdo_hw_tnl_resync();
	assert(!rows[1] && !rows[2] && !p->tnl_class[0] && !p->tnl_class[1]);
	/* One class alone is not enough; the next try completes the pair. */
	tnl_on = true; fail_mode = 2;
	fdo_hw_tnl_resync();
	assert(rows[1] && !rows[2] && closed() && !(hw_mask & 16));
	fail_mode = 0;
	fdo_hw_tnl_resync();
	assert(open_());
	/* A bridge takes the port: pause, a failed withdrawal, resume. */
	fdo_hw_g4_pause_port(0x10);
	assert(closed() && (hw_mask & 16));
	fdo_hw_g4_resume_port(0x10);
	assert(open_());
	/* The program cannot be changed: no class goes and none is offered. */
	punt_rc = -EIO;
	mutex_lock(&hw.lock); assert(fdo_hw_tnl_detach_locked(&hw, p) == -EIO); mutex_unlock(&hw.lock);
	assert(closed() && rows[1] && rows[2]);
	fdo_hw_g4_resume_port(0x10);
	assert(closed());
	punt_rc = 0;
	mutex_lock(&hw.lock); assert(!fdo_hw_tnl_detach_locked(&hw, p)); mutex_unlock(&hw.lock);
	assert(!rows[1] && !rows[2]);
	/* A bridge member gets them for its first decap flow, not before: they
	 * take the tunnel frames it only bridges out of the L2 table. */
	assert(!fdo_hw_tnl_ensure(0x10) && !rows[1]);
	p->l2_class = 3; fdo_hw_tnl_resync(); assert(!rows[1] && closed());
	tnl_on = false; assert(!fdo_hw_tnl_ensure(0x10) && !rows[1]); tnl_on = true;
	assert(!fdo_hw_tnl_ensure(0x11));
	assert(fdo_hw_tnl_ensure(0x10) && open_() && (hw_mask & 16) && !hw.lock.held);
	assert(fdo_hw_tnl_ensure(0x10));
	/* A later bridge event updates the MACs and leaves them alone. */
	assert(!fdo_hw_port_has_g4(0x10));
	p->l2_class = 0; assert(fdo_hw_port_has_g4(0x10)); p->l2_class = 3;
	mutex_lock(&hw.lock); assert(!fdo_hw_tnl_detach_locked(&hw, p)); mutex_unlock(&hw.lock);
	fail_mode = 2; assert(!fdo_hw_tnl_ensure(0x10) && closed()); fail_mode = 0;
	assert(fdo_hw_tnl_ensure(0x10));
	mutex_lock(&hw.lock); assert(!fdo_hw_tnl_detach_locked(&hw, p)); mutex_unlock(&hw.lock);
	p->l2_class = 0;
	/* A UDP class port gets none: that hook comes after the program. */
	p->g4_udp_class = 1; fdo_hw_tnl_resync(); assert(!rows[1]); p->g4_udp_class = 0;
	puts("ok");
	return 0;
}
"""


def _take(src, pattern):
    found = re.findall(pattern, src, re.M | re.S)
    assert len(found) == 1, (pattern, len(found))
    return found[0]


def _code():
    src = (FDO / "fdo_hw.c").read_text()
    func = r"^(?:static )?(?:int|u32|bool|void|u8) {}\([^;{{]*?\)\n\{{.*?^\}}\n"
    decl = [
        "static u8 fdo_hw_port_udp_class[0x28];",
        "static struct fdo_hw_pcd *fdo_hw_pcd_get(void) { return &hw; }",
        _take(src, r"^static u8 fdo_hw_port_transit\[0x28\];\n"),
        _take(src, r"^static u8 fdo_hw_port_tnl_class\[0x28\]\[2\];\n"),
        _take(src, r"^#define FDO_HW_TRANSIT_ANY[^\n]*\n"),
        _take(src, r"^#define FDO_HW_PUNT_UNKNOWN[^\n]*\n"),
    ]
    return "\n".join(decl + [_take(src, func.format(n)) for n in (
        "fdo_hw_get_tnl_class", "fdo_hw_tnl_close", "fdo_hw_tnl_open",
        "fdo_hw_punt_apply", "fdo_hw_punt_wanted", "fdo_hw_tnl_attach_locked",
        "fdo_hw_tnl_detach_locked", "fdo_hw_tnl_resync", "fdo_hw_tnl_ensure",
        "fdo_hw_port_has_g4",
        "fdo_hw_g4_pause_port", "fdo_hw_g4_resume_port")])


def test_strip_class_lifecycle(tmp_path):
    src = tmp_path / "t.c"
    src.write_text(HARNESS.replace("%(code)s", _code()))
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-variable",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-o",
                    str(tmp_path / "t"), str(src)], check=True)
    out = subprocess.run([str(tmp_path / "t")], capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout == "ok\n", out.stderr


def test_key_lanes_match_the_builder():
    """Each GEC word's length and the builder's offsets describe one layout."""
    src = (FDO / "fdo_hw.c").read_text()
    body = _take(src, r"^static void fdo_hw_tnl_attach_locked\(.*?^\}\n")
    table = body[body.index("gec[2][8]"):body.index("unsigned int i;")]
    modes = [[int(x, 16) for x in re.findall(r"0x([0-9A-F]{8})U", part)]
             for part in table.split("}, {")]
    lens = [[((w >> 24) & 0xF) + 1 for w in m] for m in modes]
    assert lens == [[16, 16, 8, 1, 4, 2, 2, 1], [8, 16, 16, 1, 4, 2, 2, 1]]
    assert [sum(x) for x in lens] == [50, 50]
    # outer header first, carried header second (0x0c/0x1c)
    assert [(w >> 8) & 0xFF for w in modes[0][:3]] == [0x1B, 0x1B, 0x0C]
    assert [(w >> 8) & 0xFF for w in modes[1][:3]] == [0x0B, 0x1C, 0x1C]


SHIM = r"""
#include <arpa/inet.h>
#include <netinet/in.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max_t(t, a, b) ((t)(a) > (t)(b) ? (t)(a) : (t)(b))
#define min_not_zero(a, b) (!(a) ? (b) : !(b) ? (a) : min(a, b))
#define U16_MAX 65535
#define ETH_DATA_LEN 1500
#define VLAN_HLEN 4
#define VLAN_VID_MASK 0xfff
#define IPV6_MIN_MTU 1280
#define FDO_TNL_V4_HDR_LEN 20
#define FDO_TNL_V6_HDR_LEN 40
#define FDO_FE_KEY_SIZE_TNL 50
static void put_unaligned_be16(u16 v, u8 *p) { p[0] = v >> 8; p[1] = (u8)v; }
struct fdo_flow_key { u8 tnl_type, tnl_decap, l4_proto, tnl_hdr_len; u16 egress_mtu, sport, dport,
	vlan_ingress_vid, pppoe_sid; u8 src_ip[16], dst_ip[16], tnl_remote[16], tnl_local[16]; };
#define fdo_flow_key_is_tnl(k) ((k)->tnl_type || (k)->tnl_decap)
struct kunit { int fails; };
#define KUNIT_EXPECT_EQ(t, a, b) KUNIT_EXPECT_EQ_MSG(t, a, b, "")
#define KUNIT_EXPECT_EQ_MSG(t, a, b, fmt, ...) do { if ((a) != (b)) { \
	(t)->fails++; printf(#a " " fmt "\n", ##__VA_ARGS__); } } while (0)
#define KUNIT_EXPECT_MEMEQ(t, a, b, n) do { if (memcmp(a, b, n)) { \
	(t)->fails++; printf("line %d differs\n", __LINE__); } } while (0)
%s
int main(void)
{
	struct kunit t = {0};

	fdo_tnl_test_flow_mtu(&t);
	fdo_tnl_test_strip_key(&t);
	return t.fails != 0;
}
"""


def test_kunit_mtu_and_key_vectors_run_natively(tmp_path):
    func = r"^(?:static )?(?:unsigned int|u16|bool|void) {}\([^;{{]*?\)\n\{{.*?^\}}\n"
    tnl = (FDO / "fdo_tunnel.c").read_text()
    flow = (FDO / "fdo_flow_offload.c").read_text()
    kunit = (FDO / "tests/fdo_test_tunnel.c").read_text()
    code = [_take(tnl, func.format(n)) for n in
            ("fdo_tnl_rx_max_ip", "fdo_tnl_checked_mtu", "fdo_tnl_flow_mtu_ok")]
    code.append(_take(flow, func.format("fdo_fe_build_key_tnl")))
    code += [_take(kunit, func.format(n)) for n in
             ("fdo_tnl_test_flow_mtu", "fdo_tnl_test_strip_key")]
    src = tmp_path / "k.c"
    src.write_text(SHIM.replace("%s\nint main", "\n".join(code) + "\nint main"))
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-sign-compare",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-o",
                    str(tmp_path / "k"), str(src)], check=True)
    out = subprocess.run([str(tmp_path / "k")], capture_output=True, text=True)
    assert out.returncode == 0, out.stdout + out.stderr
