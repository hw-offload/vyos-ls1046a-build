// SPDX-License-Identifier: GPL-2.0
/*
 * FDO - the largest packet a TCP connection can send.
 *
 * The microcode cannot hand an oversize IPv6 packet back to Linux, nor an
 * oversize IPv4 packet without DF once its outer header is inserted: both are
 * lost without an ICMP error. TCP is safe when the segment size that the
 * receiver advertised already fits. Every SYN passes the CPU, so a hook behind
 * all others reads that size after any MSS clamping and keeps it in the
 * conntrack (kernel patch 190). A connection whose SYN was not seen has no
 * bound and stays in software where one is needed.
 */

#include <linux/ip.h>
#include <linux/ipv6.h>
#include <linux/module.h>
#include <linux/netfilter.h>
#include <linux/netfilter_ipv4.h>
#include <linux/netfilter_ipv6.h>
#include <linux/skbuff.h>
#include <linux/tcp.h>
#include <linux/unaligned.h>
#include <net/net_namespace.h>
#include <net/netfilter/nf_conntrack.h>
#include <net/tcp.h>

#include "include/fdo_internal.h"

/* The MSS option, @dflt without one, 0 when the options cannot be parsed. */
u16 fdo_mss_parse(const u8 *opt, unsigned int len, u16 dflt)
{
	u16 mss = dflt;

	while (len) {
		if (opt[0] == TCPOPT_EOL)
			break;
		if (opt[0] == TCPOPT_NOP) {
			opt++;
			len--;
			continue;
		}
		if (len < 2 || opt[1] < 2 || opt[1] > len)
			return 0;
		if (opt[0] == TCPOPT_MSS) {
			if (opt[1] != TCPOLEN_MSS)
				return 0;
			mss = get_unaligned_be16(opt + 2);
		}
		len -= opt[1];
		opt += opt[1];
	}
	return mss;
}
#ifdef FDO_KUNIT_EXPORTS
EXPORT_SYMBOL_GPL(fdo_mss_parse);
#endif

static unsigned int fdo_mss_hook(void *priv, struct sk_buff *skb,
				 const struct nf_hook_state *state)
{
	enum ip_conntrack_info ctinfo;
	struct nf_conn *ct = nf_ct_get(skb, &ctinfo);
	u8 opt[MAX_TCP_OPTION_SPACE];
	const struct tcphdr *th;
	unsigned int off, len;
	struct tcphdr tcph;
	const u8 *p;
	u16 mss = 0;

	if (!ct || nf_ct_protonum(ct) != IPPROTO_TCP)
		return NF_ACCEPT;
	if (state->pf == NFPROTO_IPV4) {
		if (ip_hdr(skb)->protocol != IPPROTO_TCP ||
		    ip_hdr(skb)->frag_off & htons(IP_OFFSET))
			return NF_ACCEPT;
		off = skb_network_offset(skb) + ip_hdrlen(skb);
	} else {
		/* Behind an extension header the SYN stays unread: no bound. */
		if (ipv6_hdr(skb)->nexthdr != IPPROTO_TCP)
			return NF_ACCEPT;
		off = skb_network_offset(skb) + sizeof(struct ipv6hdr);
	}
	th = skb_header_pointer(skb, off, sizeof(tcph), &tcph);
	if (!th || !th->syn || th->doff < sizeof(tcph) / 4)
		return NF_ACCEPT;

	len = th->doff * 4 - sizeof(tcph);
	p = len ? skb_header_pointer(skb, off + sizeof(tcph), len, opt) : opt;
	if (p)
		mss = fdo_mss_parse(p, len, state->pf == NFPROTO_IPV4 ?
				    TCP_MSS_DEFAULT : IPV6_MIN_MTU -
				    sizeof(struct ipv6hdr) - sizeof(tcph));
	WRITE_ONCE(ct->proto.tcp.seen[CTINFO2DIR(ctinfo)].td_mss, mss);
	return NF_ACCEPT;
}

/*
 * The largest IP packet of @ct in direction @dir: what its receiver advertised
 * in the other direction. Options come out of the segment size (RFC 6691).
 * 0 = no bound known.
 */
unsigned int fdo_mss_max_ip(const struct nf_conn *ct, int dir, bool v6)
{
	u16 mss;

	if (!ct || nf_ct_protonum(ct) != IPPROTO_TCP)
		return 0;
	mss = READ_ONCE(ct->proto.tcp.seen[!dir].td_mss);
	return mss ? mss + sizeof(struct tcphdr) +
		     (v6 ? sizeof(struct ipv6hdr) : sizeof(struct iphdr)) : 0;
}

static const struct nf_hook_ops fdo_mss_ops[] = {
	{
		.hook		= fdo_mss_hook,
		.pf		= NFPROTO_IPV4,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP_PRI_CONNTRACK_CONFIRM - 1,
	},
	{
		.hook		= fdo_mss_hook,
		.pf		= NFPROTO_IPV6,
		.hooknum	= NF_INET_POST_ROUTING,
		.priority	= NF_IP6_PRI_LAST - 1,
	},
};
static bool fdo_mss_live;

/* Without the hook no connection has a bound; nothing else depends on it. */
void fdo_mss_init(void)
{
	int rc = nf_register_net_hooks(&init_net, fdo_mss_ops,
				       ARRAY_SIZE(fdo_mss_ops));

	fdo_mss_live = !rc;
	if (rc)
		fdo_pr_warn("mss: no SYN hook (%d), size-limited TCP stays in software\n", rc);
}

void fdo_mss_exit(void)
{
	if (fdo_mss_live)
		nf_unregister_net_hooks(&init_net, fdo_mss_ops,
					ARRAY_SIZE(fdo_mss_ops));
	fdo_mss_live = false;
}
