/* F-366: run the tree's own fman_pcd_ehash_add_key() up to the finished record. */
#include <assert.h>
#include <endian.h>
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef uint8_t u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef uint16_t __be16;
typedef uint32_t __be32;
typedef uint64_t __be64;
typedef u64 dma_addr_t;
#define __packed __attribute__((packed))
#define BIT(n) (1U << (n))
#define ALIGN(x, a) (((x) + (a) - 1) & ~((size_t)(a) - 1))
#define BUILD_BUG_ON(c) _Static_assert(!(c), #c)
#define GFP_KERNEL 0
#define cpu_to_be16 htobe16
#define cpu_to_be32 htobe32
#define pr_debug(...) do { } while (0)
#define pr_warn_ratelimited(...) do { } while (0)
#define kfree free

#include "record_defs.h"

struct fman { int unused; };
struct fman_pcd { u32 fe_stats_off, fe_frag_off; };
struct fman_pcd_ehash_cu;
struct fman_pcd_ehash_flow {
	u8 owner;
	u64 owner_token;
	bool dscp_pcp;
	u64 *bucket_h;
};
struct fman_pcd_ehash_table {
	struct fman_pcd *pcd;
	u8 key_size, hash_shift;
	u32 hash_mask;
	bool draining;
	void *table_base, *rec_pool;
};

static struct fman fman;
static u8 rec[FMAN_EHASH_FLOW_BLK_SIZE];
static size_t rec_end;
static struct fman *fman_pcd_get_fman(struct fman_pcd *p) { (void)p; return &fman; }
static bool fman_fpm_inv0_faulted(struct fman *f) { (void)f; return false; }
static int fman_pcd_ehash_recover(struct fman_pcd_ehash_table *t) { (void)t; return 0; }
static int fman_pcd_frag_pool_bpid(struct fman_pcd *p) { (void)p; return 7; }
static int fman_pcd_ehash_del_key(struct fman_pcd_ehash_table *t, const u8 *k, u8 n)
{ (void)t; (void)k; (void)n; return -ENOENT; }
static u16 fman_pcd_ehash_bucket_index(const u8 *k, u8 n, u8 s, u32 m)
{ (void)k; (void)n; (void)s; (void)m; return 0; }
static void *kzalloc(size_t n, int f) { (void)f; return calloc(1, n); }
static void *dma_pool_zalloc(void *p, int f, dma_addr_t *d)
{ (void)p; (void)f; *d = 0; memset(rec, 0, sizeof(rec)); return rec; }
/* accepts, so that the strip's own refusal is what the test sees */
static int fman_pcd_natpt_check(const struct fman_pcd_vlan_params *v, u16 e)
{ (void)v; (void)e; return 0; }
static size_t fman_pcd_ehash_emit_natpt(u8 *r, size_t o, size_t p, u32 s,
					const struct fman_pcd_vlan_params *v,
					const u8 *d, const u8 *sm, u16 e)
{ (void)r; (void)o; (void)p; (void)s; (void)v; (void)d; (void)sm; (void)e; abort(); }

#include "record_body.h"

static const u8 dst[6] = { 2, 0, 0, 0, 0, 1 }, src[6] = { 2, 0, 0, 0, 0, 2 };
static struct fman_pcd pcd = { .fe_stats_off = 0x0a1b2c, .fe_frag_off = 0x0d0e0f };
static struct fman_pcd_ehash_table tbl = { .pcd = &pcd, .hash_mask = 0xff, .rec_pool = &pcd };

static int add(u8 key_size, u16 eth, const struct fman_pcd_nat_params *nat,
	       const struct fman_pcd_vlan_params *v)
{
	u8 key[56];

	memset(key, 0xa5, sizeof(key));
	tbl.key_size = key_size;
	return fman_pcd_ehash_add_key(&tbl, key, key_size, 0x100, 0x123456, true,
				      eth ? dst : NULL, eth ? src : NULL, eth, nat, v, 0, 1);
}

static void dump(const char *name, int rc)
{
	printf("%s %d ", name, rc);
	for (size_t i = 0; !rc && i < rec_end; i++)
		printf("%02x", rec[i]);
	printf("\n");
}

/* Records that existed before F-366; the caller compares two trees. */
static void legacy(void)
{
	struct fman_pcd_vlan_params v = {0};
	struct fman_pcd_nat_params n = { .flags = FMAN_PCD_NATF_SNAT | FMAN_PCD_NATF_SPAT };

	dump("plain4", add(50, 0x0800, NULL, NULL));
	dump("plain6", add(50, 0x86dd, NULL, NULL));
	dump("rx", add(50, 0, NULL, NULL));
	dump("nat", add(50, 0x0800, &n, NULL));
	v.flags = FMAN_PCD_VLANF_PUSH; v.push_tci = 10; v.push_tpid = 0x8100;
	dump("push", add(50, 0x0800, NULL, &v));
	v.flags = FMAN_PCD_VLANF_POP; v.ingress_vid = 20;
	dump("pop", add(50, 0x0800, NULL, &v));
	memset(&v, 0, sizeof(v)); v.egress_mtu = 1400;
	dump("mtu", add(50, 0x0800, NULL, &v));
	memset(&v, 0, sizeof(v)); v.tnl_type = 2; v.tnl_hdr_len = 20;
	memset(v.tnl_hdr, 0x45, 20);
	dump("insert6o4", add(50, 0x86dd, NULL, &v));
	memset(&v, 0, sizeof(v)); v.tnl_type = 1; v.tnl_hdr_len = 40;
	memset(v.tnl_hdr, 0x60, 40);
	dump("insert4o6", add(50, 0x0800, NULL, &v));
}

#ifdef F366
static u8 *ops(u8 key_size) { return rec + 8 + ALIGN(key_size, 4); }
static u32 be32(const u8 *p) { u32 v; memcpy(&v, p, 4); return be32toh(v); }
static u16 be16(const u8 *p) { u16 v; memcpy(&v, p, 2); return be16toh(v); }

static void strip(u8 mode, bool push)
{
	const u16 eth = mode == 1 ? 0x0800 : 0x86dd;
	const u8 want[] = { 0x04, 0x11, 0x12, 0x19, mode == 1 ? 0x21 : 0x29 };
	struct fman_pcd_vlan_params v = { .tnl_decap = mode };
	const u8 *o = ops(45), *p = o + 16;
	unsigned int n = sizeof(want);

	if (push) {
		v.flags = FMAN_PCD_VLANF_PUSH; v.push_tci = 30; v.push_tpid = 0x8100;
	}
	assert(add(45, eth, NULL, &v) == 0);
	assert(!memcmp(o, want, n));
	if (push)
		assert(o[n++] == 0x42);
	assert(o[n] == 0x41 && o[n + 1] == 0x01 && o[n + 2] == 0);
	assert(be32(p) == pcd.fe_stats_off);		/* 04 */
	assert(be32(p + 4) == 0 && be32(p + 8) == pcd.fe_stats_off && !be32(p + 12));	/* 12 */
	assert(be32(p + 16) == 0);			/* 19: no DSCP copy, no statistics */
	assert(be32(p + 20) == 0);			/* 21 or 29 */
	p += 24;
	if (push) {
		assert(be32(p) == (1U << 24 | pcd.fe_stats_off));
		assert(be32(p + 4) == (30U << 16 | eth));
		p += 8;
	}
	assert(be32(p) == 0x4000000e && !memcmp(p + 4, dst, 6) && !memcmp(p + 10, src, 6));
	assert(be16(p + 16) == (push ? 0x8100 : eth));
	p += 20;
	/* no fragmentation, no header growth, no pool */
	assert(be16(p) == 0xffff && !p[2] && !p[3] && be32(p + 4) == 0x123456);
	assert(!be32(p + 8) && !be32(p + 12) && p + 16 == rec + rec_end);
}

static void checked_insert(u8 mode)
{
	const u16 eth = mode == 1 ? 0x0800 : 0x86dd;
	const u8 len = mode == 1 ? 40 : 20;
	const u8 want[] = { 0x05, 0x04, 0x11, 0x12, mode == 1 ? 0x21 : 0x29, 0x44, 0x41, 0x01, 0 };
	struct fman_pcd_vlan_params v = { .tnl_type = mode, .tnl_hdr_len = len };
	const u8 *o = ops(50), *e;

	/* the check and FRAG_DISABLE come together or not at all */
	v.egress_mtu = 1500;
	assert(add(50, eth, NULL, &v) == -EOPNOTSUPP);
	v.egress_mtu = 0; v.flags = FMAN_PCD_VLANF_FRAG_DISABLE;
	assert(add(50, eth, NULL, &v) < 0);
	v.egress_mtu = 1500;
	assert(add(50, eth, NULL, &v) == 0);
	assert(!memcmp(o, want, sizeof(want)));
	e = rec + rec_end - 16;
	assert(o + 16 + o[16] == e);			/* 05 points at the ENQ parameters */
	assert(o[17] == (mode == 1 ? 3 : 1));		/* DF honoured for a carried IPv4 */
	assert(be16(e) == 1500 && e[2] == len);
	assert(be32(e + 12) == (0x08U << 24 | pcd.fe_frag_off));
	assert(rec_end <= 256);
}

/* The underlay's tag and session: behind the outer header, innermost first. */
static void insert_l2(u8 mode, bool session, bool tag, bool nat)
{
	const u16 eth = mode == 1 ? 0x0800 : 0x86dd, outer = mode == 1 ? 0x86dd : 0x0800;
	const u8 len = mode == 1 ? 40 : 20;
	struct fman_pcd_nat_params n = { .is_v6 = mode == 2,
		.flags = FMAN_PCD_NATF_SNAT | FMAN_PCD_NATF_DNAT |
			 FMAN_PCD_NATF_SPAT | FMAN_PCD_NATF_DPAT };
	struct fman_pcd_vlan_params v = { .tnl_type = mode, .tnl_hdr_len = len,
		.egress_mtu = 1480, .flags = FMAN_PCD_VLANF_FRAG_DISABLE,
		.pppoe_sid = 0x1234, .push_tci = 300, .push_tpid = 0x8100 };
	const u8 *o = ops(50), *op, *p;

	v.flags |= (session ? FMAN_PCD_VLANF_PPPOE_INSERT : 0) | (tag ? FMAN_PCD_VLANF_PUSH : 0);
	memset(v.tnl_hdr, 0x5a, len);
	assert(add(50, eth, nat ? &n : NULL, &v) == 0);
	assert(rec_end + 8 <= 256);			/* the context pointer fits */
	op = memchr(o, 0x44, 16);
	assert(op);
	op++;
	p = rec + rec_end - 16 - 20 - (tag ? 8 : 0) - (session ? 8 : 0) - 8 - len;
	assert(be32(p) == ((u32)mode << 24 | (u32)len << 16 | 1) && !be32(p + 4));
	assert(p[8] == 0x5a && p[8 + len - 1] == 0x5a);
	p += 8 + len;
	if (session) {
		assert(*op++ == 0x43 && be32(p) == pcd.fe_stats_off && be32(p + 4) == 0x11001234);
		p += 8;
	}
	if (tag) {
		assert(*op++ == 0x42 && be32(p) == (1U << 24 | pcd.fe_stats_off));
		assert(be32(p + 4) == (300U << 16 | (session ? 0x8864 : outer)));
		p += 8;
	}
	assert(op[0] == 0x41 && op[1] == 0x01 && op[2] == 0);
	assert(be16(p + 16) == (tag ? 0x8100 : session ? 0x8864 : outer));
	assert(rec[rec_end - 14] == len);		/* expansion: the outer IP header only */
}

static void strip_l2(u8 mode, bool session, bool tag, bool push)
{
	const u16 eth = mode == 1 ? 0x0800 : 0x86dd;
	struct fman_pcd_vlan_params v = { .tnl_decap = mode, .ingress_vid = tag ? 300 : 0,
		.push_tci = 30, .push_tpid = 0x8100 };
	const u8 *o = ops(50), *p = o + 16;
	unsigned int n = 0;

	v.flags = (session ? FMAN_PCD_VLANF_PPPOE_STRIP : 0) | (tag ? FMAN_PCD_VLANF_POP : 0) |
		  (push ? FMAN_PCD_VLANF_PUSH : 0);
	assert(add(50, eth, NULL, &v) == 0);
	assert(o[n++] == 0x04 && o[n++] == 0x11 && o[n++] == 0x12);
	assert(be16(p + 4) == (tag ? 300 : 0));
	p += 16;
	if (session) {
		assert(o[n++] == 0x14 && be32(p) == pcd.fe_stats_off);
		p += 4;
	}
	assert(o[n++] == 0x19 && !be32(p));
	assert(o[n++] == (mode == 1 ? 0x21 : 0x29));
	if (push)
		assert(o[n++] == 0x42);
	assert(o[n++] == 0x41 && o[n++] == 0x01 && o[n] == 0);
}

static void inherit(void)
{
	struct fman_pcd_vlan_params v = { .tnl_type = 1, .tnl_hdr_len = 40, .tnl_inherit_tc = true };

	assert(add(50, 0x0800, NULL, &v) == 0);
	assert(be32(rec + rec_end - 16 - 20 - 48) == 0x09280001);
	v.tnl_type = 2; v.tnl_hdr_len = 20;
	assert(add(50, 0x86dd, NULL, &v) < 0);		/* no such flag for 6in4 */
}

static void refusals(void)
{
	struct fman_pcd_nat_params n = { .flags = FMAN_PCD_NATF_SNAT };
	const struct fman_pcd_vlan_params ok = { .tnl_decap = 2 };
	struct fman_pcd_vlan_params v = ok;
#define NO(change) do { v = ok; change; assert(add(45, 0x86dd, NULL, &v) < 0); } while (0)

	assert(add(45, 0x86dd, NULL, &v) == 0);
	assert(add(45, 0x0800, NULL, &v) < 0);		/* wrong carried family */
	assert(add(45, 0, NULL, &v) < 0);		/* no L2/TX terminal */
	assert(add(45, 0x86dd, &n, &v) < 0);
	NO(v.tnl_decap = 3);
	NO(v.tnl_type = 2; v.tnl_hdr_len = 20);
	NO(v.egress_mtu = 1400);
	NO(v.egress_mtu = 1400; v.sec_police = true);
	NO(v.dscp_fq_map = true);
	NO(v.dscp_pcp_map = true);
	NO(v.push_tpid2 = 0x88a8);
	NO(v.natpt_dir = 1);
	NO(v.tnl_inherit_tc = true);
	for (unsigned int bit = 0; bit < 8 * sizeof(v.flags); bit++)
		if (!(BIT(bit) & (FMAN_PCD_VLANF_PUSH | FMAN_PCD_VLANF_POP |
				  FMAN_PCD_VLANF_PPPOE_STRIP)))
			NO(v.flags = BIT(bit));
}
#endif

int main(void)
{
	legacy();
#ifdef F366
	for (u8 mode = 1; mode <= 2; mode++) {
		strip(mode, false);
		strip(mode, true);
		checked_insert(mode);
		for (unsigned int i = 0; i < 8; i++) {
			insert_l2(mode, i & 1, i & 2, i & 4);
			strip_l2(mode, i & 1, i & 2, i & 4);
		}
	}
	inherit();
	refusals();
#endif
	return 0;
}
