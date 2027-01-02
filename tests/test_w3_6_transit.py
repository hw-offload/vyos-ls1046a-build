"""W3-6 transit tunnels: what fdo.ko admits, and the parser mask it asks for.

Runs the admission and punt-mask functions of fdo_hw.c against a mock FMan under
ASan/UBSan. The parser programs themselves are run by bin/test-f332-miss-rss.py.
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
#include <netinet/in.h>
typedef uint8_t u8; typedef uint16_t u16; typedef uint32_t u32;
#define U32_MAX 0xffffffffu
#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))
#define READ_ONCE(x) (x)
#define WRITE_ONCE(x, v) ((x) = (v))
#define fdo_pr_warn(...) ((void)0)
#define fdo_pr_info(fmt, ...) ((void)sizeof(printf(fmt, ##__VA_ARGS__)))
#define FDO_FAM_V4 1
#define FDO_FAM_V6 2
#define FDO_FLOW_L3_IPV4 1
#define FDO_FLOW_L3_IPV6 2
#define FMAN_PCD_PUNT_TCP_CTL 1u
#define FMAN_PCD_PUNT_TTL 2u
#define FMAN_PCD_PUNT_TRANSIT 4u
#define FMAN_PCD_PUNT_TRANSIT_ESP 8u
#define FMAN_PCD_FE_PROFILE_ROUTED 1
struct fdo_flow_key { u8 l3_proto, l4_proto, nat_flags, tnl_type, tnl_decap; u32 xfrm_id, in_xfrm_id;
	u16 pppoe_sid, pppoe_push_sid; };
#define fdo_flow_key_is_tnl(k) ((k)->tnl_type || (k)->tnl_decap)
#define FMAN_PCD_PUNT_DECAP 16u
static bool tnl_on;
static bool fdo_tnl_enabled(void) { return tnl_on; }
struct mutex { bool held; };
static void mutex_lock(struct mutex *m) { assert(!m->held); m->held = true; }
static void mutex_unlock(struct mutex *m) { assert(m->held); m->held = false; }
#define U8_MAX 255
#define U16_MAX 65535
#define FDO_HW_MAX_PORTS 2
#define FDO_FE_KEY_SIZE_G4_ESP 49
struct fman_pcd_fe_class_cfg { u8 hxs_slot, key_size; u16 hash_mask; bool custom_gec; u32 gec[8]; };
struct fdo_hw_port { bool in_use, offload_engaged, fe_retained, teardown_in_progress,
	g4_esp_suspended_for_l2; int engaged_profile; u16 g4_esp_claims; u8 port_id, g4_esp_class, l2_class, tnl_class[2];
	u32 punt_mask; };
struct fdo_hw_pcd { void *fman; struct mutex lock; struct fdo_hw_port port[FDO_HW_MAX_PORTS]; };
static struct fdo_hw_pcd hw;
static struct fdo_hw_pcd *fdo_hw_pcd_get(void) { return &hw; }
static int esp_records, flush_rc, flushes;
static int fman_pcd_fe_class_attach(void *fm, u8 id, const struct fman_pcd_fe_class_cfg *c, u8 *idx);
static int fdo_flow_transit_esp_flush(u8 id);
static int fman_pcd_fe_class_detach(void *fm, u8 id, u8 idx);
void fdo_hw_g4_esp_release(u8 hw_port_id);
static bool fdo_g4_udp_class; static int sa_records;
static u8 family[0x40]; static bool l2_only[0x40];
static unsigned long *fdo_hw_port_l2_only;
static bool test_bit(unsigned int n, unsigned long *m) { (void)m; return l2_only[n]; }
static u8 fdo_hw_port_family_get(u8 id) { return family[id]; }
static u32 hw_mask, arena_lacks; static int set_rc;
static int fman_pcd_ctl_punt_set(void *fm, u8 id, u32 mask);
static u32 fman_pcd_ctl_punt_get(void *fm, u8 id) { (void)fm; (void)id; return hw_mask & ~arena_lacks; }
%(code)s
static int fman_pcd_ctl_punt_set(void *fm, u8 id, u32 mask)
{
	(void)fm;
	assert(!fdo_hw_port_transit[id]);	/* closed while the program changes */
	if (set_rc) return set_rc;
	hw_mask = mask;
	return 0;
}
/* F-323: no ESP class while the routed table has a protocol 50 record. */
static int fman_pcd_fe_class_attach(void *fm, u8 id, const struct fman_pcd_fe_class_cfg *c, u8 *idx)
{
	(void)fm; (void)id;
	assert(hw.lock.held && c->hxs_slot == 12 && !(hw_mask & FMAN_PCD_PUNT_TRANSIT_ESP));
	if (esp_records)
		return -EBUSY;
	*idx = 2;
	return 0;
}
static int fman_pcd_fe_class_detach(void *fm, u8 id, u8 idx)
{
	(void)fm;
	assert(hw.lock.held && id == 0x10 && idx == 2);
	/* ESP transit must not open while the class is there. */
	assert(!(hw_mask & FMAN_PCD_PUNT_TRANSIT_ESP));
	return sa_records ? -EBUSY : 0;
}
static int fdo_flow_transit_esp_flush(u8 id)
{
	struct fdo_flow_key k = { .l3_proto = FDO_FLOW_L3_IPV4, .l4_proto = IPPROTO_ESP };

	assert(!hw.lock.held && id == 0x10);
	flushes++;
	/* A parameter rewrite meanwhile must not open ESP transit again. */
	assert(!fdo_hw_punt_apply(&hw, &hw.port[1], fdo_hw_punt_wanted(&hw.port[1])));
	assert(fdo_hw_flow_family_ok(0x10, &k));
	if (!flush_rc)
		esp_records = 0;
	return flush_rc;
}
static void check_takeover(void)
{
	struct fdo_hw_port *p = &hw.port[1];
	struct fdo_flow_key k = { .l3_proto = FDO_FLOW_L3_IPV4, .l4_proto = IPPROTO_ESP };
	u8 idx = 0;

	hw.fman = &hw;
	*p = (struct fdo_hw_port){ .in_use = true, .offload_engaged = true, .engaged_profile = 1, .port_id = 0x10 };
	assert(!fdo_hw_punt_apply(&hw, p, fdo_hw_punt_wanted(p)) && !fdo_hw_flow_family_ok(0x10, &k));
	esp_records = 1;
	assert(fdo_hw_g4_esp_ensure(0x10, &idx) == -EBUSY);	/* seen on the board */
	/* A failed withdrawal gives ESP transit back. */
	flush_rc = -EIO;
	assert(fdo_hw_g4_esp_takeover(0x10, &idx) == -EIO && !p->g4_esp_class && !p->g4_esp_claims);
	assert(p->punt_mask == 15 && !fdo_hw_flow_family_ok(0x10, &k));
	flush_rc = 0;
	assert(!fdo_hw_g4_esp_takeover(0x10, &idx) && idx == 2 && p->g4_esp_class == 2);
	assert(flushes == 2 && p->g4_esp_claims == 1 && p->punt_mask == 7 && fdo_hw_flow_family_ok(0x10, &k));
	/* The next SA finds the class and withdraws nothing. */
	idx = 0;
	assert(!fdo_hw_g4_esp_takeover(0x10, &idx) && idx == 2 && flushes == 2);
	assert(fdo_hw_g4_esp_takeover(0x11, &idx) == -ENODEV && flushes == 2 && !hw.lock.held);
	/* Only the last SA gives the class up, and not with a record left in it. */
	fdo_hw_g4_esp_release(0x10);
	assert(p->g4_esp_claims == 1 && p->g4_esp_class == 2 && p->punt_mask == 7);
	sa_records = 1;
	fdo_hw_g4_esp_release(0x10);
	assert(!p->g4_esp_claims && p->g4_esp_class == 2 && p->punt_mask == 7 && !p->fe_retained);
	sa_records = 0;
	assert(!fdo_hw_g4_esp_takeover(0x10, &idx) && p->g4_esp_claims == 1 && flushes == 2);
	p->g4_esp_suspended_for_l2 = true;
	fdo_hw_g4_esp_release(0x10);
	assert(!p->g4_esp_class && !p->g4_esp_suspended_for_l2 && p->punt_mask == 15);
	assert(!fdo_hw_flow_family_ok(0x10, &k));
	fdo_hw_g4_esp_release(0x10);	/* never below zero */
	assert(!p->g4_esp_claims && !hw.lock.held);
	/* The UDP class option keeps the ESP class for good. */
	assert(!fdo_hw_g4_esp_takeover(0x10, &idx));
	fdo_g4_udp_class = true;
	fdo_hw_g4_esp_release(0x10);
	assert(p->g4_esp_class == 2 && p->punt_mask == 7);
	fdo_g4_udp_class = false;
}
int main(void)
{
	struct fdo_hw_pcd h = {0};
	struct fdo_hw_port p = { .in_use = true, .offload_engaged = true, .engaged_profile = 1, .port_id = 0x10 };
	struct fdo_flow_key k = { .l3_proto = FDO_FLOW_L3_IPV4, .l4_proto = IPPROTO_ESP };

	family[0x10] = FDO_FAM_V4 | FDO_FAM_V6;
	/* Default off: nothing changes. */
	assert(fdo_hw_punt_wanted(&p) == 3);
	assert(!fdo_hw_punt_apply(&h, &p, 3) && fdo_hw_flow_family_ok(0x10, &k));
	fdo_transit_offload = true;
	assert(fdo_hw_punt_wanted(&p) == 15);
	assert(!fdo_hw_punt_apply(&h, &p, 15));
	for (unsigned int proto = 0; proto < 256; proto++) {
		bool l4 = proto == 6 || proto == 17;

		k.l4_proto = (u8)proto;
		k.l3_proto = FDO_FLOW_L3_IPV4;
		assert(!fdo_hw_flow_family_ok(0x10, &k) ==
		       (l4 || proto == 4 || proto == 41 || proto == 47 || proto == 50));
		k.l3_proto = FDO_FLOW_L3_IPV6;
		assert(!fdo_hw_flow_family_ok(0x10, &k) == (l4 || proto == 50));
		assert(fdo_hw_flow_family_ok(0x11, &k) && fdo_hw_flow_family_ok(0x3f, &k));
	}
	k = (struct fdo_flow_key){ .l3_proto = FDO_FLOW_L3_IPV4, .l4_proto = IPPROTO_GRE };
	assert(!fdo_hw_flow_family_ok(0x10, &k));
#define REFUSED(f) do { k.f = 1; assert(fdo_hw_flow_family_ok(0x10, &k)); k.f = 0; } while (0)
	REFUSED(nat_flags); REFUSED(xfrm_id); REFUSED(in_xfrm_id);
	REFUSED(tnl_type); REFUSED(pppoe_sid); REFUSED(pppoe_push_sid);
	family[0x10] = FDO_FAM_V6;
	assert(fdo_hw_flow_family_ok(0x10, &k));
	family[0x10] = FDO_FAM_V4 | FDO_FAM_V6;
	/* A port that terminates IPsec keeps ESP for its SPI class. */
	p.g4_esp_class = 2;
	assert(fdo_hw_punt_wanted(&p) == 7 && !fdo_hw_punt_apply(&h, &p, 7));
	assert(!fdo_hw_flow_family_ok(0x10, &k));
	k.l4_proto = IPPROTO_ESP;
	assert(fdo_hw_flow_family_ok(0x10, &k));
	p.g4_esp_class = 0;
	/* Full parser arena, failed write, and ttl_punt=0 all refuse. */
	arena_lacks = 12;
	assert(!fdo_hw_punt_apply(&h, &p, 15) && fdo_hw_flow_family_ok(0x10, &k));
	arena_lacks = 0;
	p.punt_mask = 3;
	assert(!fdo_hw_punt_apply(&h, &p, 15) && !fdo_hw_flow_family_ok(0x10, &k));
	set_rc = -EIO;
	assert(fdo_hw_punt_apply(&h, &p, 3) && p.punt_mask == U32_MAX && fdo_hw_flow_family_ok(0x10, &k));
	fdo_ttl_punt = false;
	assert(fdo_hw_punt_wanted(&p) == 1);
	fdo_ttl_punt = true;
	set_rc = 0;
	check_takeover();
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
    func = r"^(?:static )?(?:int |u32 |bool |void |struct fdo_hw_port \*){}\([^;{{]*?\)\n\{{.*?^\}}\n"
    return "\n".join(
        [
            "static bool fdo_tcp_ctl_punt = true, fdo_ttl_punt = true, fdo_transit_offload;",
            _take(src, r"^static u8 fdo_hw_port_transit\[0x28\];\n"),
            _take(src, r"^static u8 fdo_hw_port_tnl_class\[0x28\]\[2\];\n"),
            _take(src, r"^static void fdo_hw_tnl_close\(.*?^\}\n"),
            _take(src, r"^static void fdo_hw_tnl_open\(.*?^\}\n"),
            _take(src, r"^#define FDO_HW_TRANSIT_ANY[^\n]*\n"),
            _take(src, r"^#define FDO_HW_PUNT_UNKNOWN[^\n]*\n"),
        ]
        + [
            _take(src, func.format(name))
            for name in (
                "fdo_hw_transit_bit", "fdo_hw_transit_ok", "fdo_hw_flow_family_ok",
                "fdo_hw_punt_apply", "fdo_hw_punt_wanted",
                "fdo_hw_g4_esp_attach_locked", "fdo_hw_g4_esp_ensure", "fdo_hw_port_by_id_locked",
                "fdo_hw_g4_esp_takeover", "fdo_hw_g4_esp_release",
            )
        ]
    )


def test_admission(tmp_path):
    src = tmp_path / "t.c"
    src.write_text(HARNESS.replace("%(code)s", _code()))
    subprocess.run(["gcc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-variable",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all", "-o",
                    str(tmp_path / "t"), str(src)], check=True)
    out = subprocess.run([str(tmp_path / "t")], capture_output=True, text=True)
    assert out.returncode == 0 and out.stdout == "ok\n", out.stderr


def test_esp_class_takes_the_parser_back_first():
    src = (FDO / "fdo_hw.c").read_text()
    body = _take(src, r"^static int fdo_hw_g4_esp_attach_locked\(.*?^\}\n")
    assert body.index("~FMAN_PCD_PUNT_TRANSIT_ESP") < body.index("fman_pcd_fe_class_attach(")


def test_default_off_and_wired():
    src = (FDO / "fdo_hw.c").read_text()
    assert "static bool fdo_transit_offload;\nmodule_param_named(transit_offload, fdo_transit_offload, bool, 0444);" in src
    setup = (ROOT / "bin/ci-setup-kernel.sh").read_text()
    order = [setup.index(x) for x in ("kernel-fixups/F_364.py", "kernel-fixups/F_365.py", "bin/test-f332-miss-rss.py\" \"$(pwd)")]
    assert order == sorted(order)
    assert "189-nf-flow-offload-transit-tunnels.patch" in setup
    cli = (ROOT / "data/vyos-1x-101-offload-transit-tunnels.patch").read_text()
    assert "+from vyos.utils.file import read_file\n" in cli


def test_sa_gives_the_esp_class_up_last():
    src = (FDO / "fdo_xfrm.c").read_text()
    assert src.count("fdo_hw_g4_esp_takeover(port,") == 1 and src.count("fdo_hw_g4_esp_release(sa->") == 1
    rel = _take(src, r"^static void fdo_xfrm_sa_release\(.*?^\}\n")
    order = [rel.index(x) for x in ("fdo_xfrm_del_esp_record(", "fdo_flow_xfrm_flush_all(",
                                    "fdo_xfrm_esp_unclaim(sa);", "kfree(sa);")]
    assert order == sorted(order)
    add = _take(src, r"^static int fdo_xfrm_state_add\(.*?^\}\n")
    # Both ways out without a steered SA: preparation failed, or the SEC refused it.
    assert add.count("fdo_xfrm_esp_unclaim(sa);") == 2
