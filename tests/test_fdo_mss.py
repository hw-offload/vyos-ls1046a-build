"""Host test: the SYN hook keeps the clamped MSS per direction, and the bound derived from it."""

import re
import subprocess
from pathlib import Path

import pytest

pytestmark = pytest.mark.host
ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "kernel/fdo/oot-modules/fdo/fdo_mss.c"

HARNESS = r"""
#include <arpa/inet.h>
#include <assert.h>
#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/tcp.h>
#include <stdbool.h>
#include <string.h>
#undef IP_OFFSET
#undef TCP_MSS_DEFAULT
#undef IPV6_MIN_MTU
#undef MAX_TCP_OPTION_SPACE
typedef unsigned char u8; typedef unsigned short u16;
enum { TCPOPT_EOL, TCPOPT_NOP, TCPOPT_MSS }; enum { TCPOLEN_MSS = 4 };
enum { NF_ACCEPT = 1, NFPROTO_IPV4 = 2, NFPROTO_IPV6 = 10 };
enum { TCP_MSS_DEFAULT = 536, IPV6_MIN_MTU = 1280, MAX_TCP_OPTION_SPACE = 40, IP_OFFSET = 0x1fff };
enum ip_conntrack_info { IP_CT_ESTABLISHED, IP_CT_RELATED, IP_CT_NEW, IP_CT_ESTABLISHED_REPLY, IP_CT_RELATED_REPLY };
#define CTINFO2DIR(i) ((i) >= IP_CT_ESTABLISHED_REPLY)
#define WRITE_ONCE(a, b) ((a) = (b))
#define READ_ONCE(a) (a)
struct nf_conn { u8 l4; struct { struct { struct { u16 td_mss; } seen[2]; } tcp; } proto; };
struct sk_buff { u8 *data; unsigned len; struct nf_conn *ct; enum ip_conntrack_info ci; };
struct nf_hook_state { u8 pf; };
static struct nf_conn *nf_ct_get(struct sk_buff *s, enum ip_conntrack_info *c) { *c = s->ci; return s->ct; }
static u8 nf_ct_protonum(const struct nf_conn *c) { return c->l4; }
static struct iphdr *ip_hdr(struct sk_buff *s) { return (void *)s->data; }
static struct ipv6hdr *ipv6_hdr(struct sk_buff *s) { return (void *)s->data; }
static int skb_network_offset(struct sk_buff *s) { (void)s; return 0; }
static unsigned ip_hdrlen(struct sk_buff *s) { return ip_hdr(s)->ihl * 4; }
static u16 get_unaligned_be16(const u8 *p) { return p[0] << 8 | p[1]; }
static void *skb_header_pointer(struct sk_buff *s, unsigned off, unsigned len, void *buf)
{ if (off + len > s->len) return NULL; memcpy(buf, s->data + off, len); return buf; }
#include "body.h"

static struct nf_conn ct;
static u8 pkt[128] __attribute__((aligned(8)));
static void syn(int v6, int ipopt, int synbit, const char *opt, unsigned olen, enum ip_conntrack_info ci, int cut)
{
	unsigned hl = v6 ? 40 : 20 + ipopt; struct tcphdr *th = (void *)(pkt + hl);
	struct nf_hook_state st = { v6 ? NFPROTO_IPV6 : NFPROTO_IPV4 };
	struct sk_buff s = { pkt, hl + 20 + olen - cut, &ct, ci };
	memset(pkt, 0, sizeof(pkt));
	if (v6) { ipv6_hdr(&s)->version = 6; ipv6_hdr(&s)->nexthdr = 6; }
	else { ip_hdr(&s)->version = 4; ip_hdr(&s)->ihl = hl / 4; ip_hdr(&s)->protocol = 6; }
	th->syn = synbit; th->doff = 5 + olen / 4; memcpy(pkt + hl + 20, opt, olen);
	assert(fdo_mss_hook(NULL, &s, &st) == NF_ACCEPT);
}
int main(void)
{
	assert(!fdo_mss_max_ip(NULL, 0, false));
	ct.l4 = 17; ct.proto.tcp.seen[1].td_mss = 99; assert(!fdo_mss_max_ip(&ct, 0, false));
	ct.l4 = 6; ct.proto.tcp.seen[1].td_mss = 0;
	assert(!fdo_mss_max_ip(&ct, 0, true));
	/* The initiator's SYN bounds the replies, the SYN-ACK the original direction. */
	syn(1, 0, 1, "\1\1\4\2\2\4\5\x8c", 8, IP_CT_NEW, 0);
	assert(fdo_mss_max_ip(&ct, 1, true) == 1480 && !fdo_mss_max_ip(&ct, 0, true));
	syn(1, 0, 1, "\2\4\5\xa0", 4, IP_CT_ESTABLISHED_REPLY, 0);
	assert(fdo_mss_max_ip(&ct, 0, true) == 1500 && fdo_mss_max_ip(&ct, 1, true) == 1480);
	/* Only a SYN counts. */
	syn(1, 0, 0, "\2\4\1\1", 4, IP_CT_ESTABLISHED, 0);
	assert(fdo_mss_max_ip(&ct, 1, true) == 1480);
	/* A retransmitted SYN counts again; IPv4 options move the header. */
	syn(0, 8, 1, "\2\4\5\x8c", 4, IP_CT_NEW, 0);
	assert(fdo_mss_max_ip(&ct, 1, false) == 1460);
	/* No option: the protocol default. Cut or malformed: no bound. */
	syn(0, 0, 1, "", 0, IP_CT_NEW, 0); assert(fdo_mss_max_ip(&ct, 1, false) == 576);
	syn(1, 0, 1, "", 0, IP_CT_NEW, 0); assert(fdo_mss_max_ip(&ct, 1, true) == 1280);
	syn(1, 0, 1, "\2\4\5\x8c", 4, IP_CT_NEW, 1); assert(!fdo_mss_max_ip(&ct, 1, true));
	syn(1, 0, 1, "\2\5\5\x8c", 4, IP_CT_NEW, 0); assert(!fdo_mss_max_ip(&ct, 1, true));
	return 0;
}
"""


def test_syn_hook_and_bound(tmp_path):
    src = SRC.read_text()
    body = src[src.index("u16 fdo_mss_parse("):src.index("static const struct nf_hook_ops")]
    (tmp_path / "body.h").write_text(body)
    (tmp_path / "t.c").write_text(HARNESS)
    subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-Wno-unused-parameter",
                    "-Wno-sign-compare", "-Wno-address-of-packed-member", "-fsanitize=address,undefined",
                    "-I", str(tmp_path), str(tmp_path / "t.c"), "-o", str(tmp_path / "t")], check=True)
    subprocess.run([str(tmp_path / "t")], check=True, timeout=15)


def test_hook_runs_behind_every_clamp():
    src = SRC.read_text()
    assert src.count(".hooknum	= NF_INET_POST_ROUTING,") == 2
    assert "NF_IP_PRI_CONNTRACK_CONFIRM - 1" in src and "NF_IP6_PRI_LAST - 1" in src


def test_kernel_patch_uses_padding_only():
    patch = (ROOT / "kernel/common/patches/fixes/190-nf-conntrack-tcp-mss.patch").read_text()
    added = [l for l in patch.splitlines() if re.match(r"\+(?!\+)", l)]
    assert len(added) == 1 and "u_int16_t	td_mss;" in added[0]
    assert "190-nf-conntrack-tcp-mss.patch" in (ROOT / "bin/ci-setup-kernel.sh").read_text()
