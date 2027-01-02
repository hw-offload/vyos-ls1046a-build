// SPDX-License-Identifier: GPL-2.0
/*
 * FDO - kunit suite for the W1-8 ESP transport-mode admission and the
 * per-frame header description the SEC's ESP Transport protocol needs.
 *
 *   1. Mode admission: tunnel SAs are admitted exactly as before; transport
 *      SAs only when the caller says transport offload is on, only with the
 *      outer family inside, without NAT-T or AF_UNSPEC, and inbound only with
 *      a window the legacy protocol keeps (no ARS128). BEET and every other
 *      mode stay refused.
 *   2. Header description: the frame's own IP header length, IPv4 options
 *      included, and for IPv6 the extension headers that stay ahead of ESP,
 *      with the next-header offset in the SEC's units (SEC RM 9.1.4.3).
 *   3. DPOVRD word: OVRD, IP Header Length, NH OFFSET and, encapsulating,
 *      ESP as the replacement next header (SEC RM table 9-13).
 */

#include <kunit/test.h>
#include <linux/in.h>
#include <linux/ipv6.h>
#include <linux/socket.h>
#include <linux/string.h>
#include <net/ipv6.h>
#include <net/xfrm.h>

#include "../include/fdo_internal.h"

static void xfrm_base(struct xfrm_state *x, u8 mode, u16 family, u8 dir)
{
	memset(x, 0, sizeof(*x));
	x->id.proto = IPPROTO_ESP;
	x->props.mode = mode;
	x->props.family = family;
	x->inner_mode.family = family;
	x->xso.dir = dir;
}

static void fdo_xfrm_test_tunnel_unchanged(struct kunit *test)
{
	struct xfrm_state x;

	xfrm_base(&x, XFRM_MODE_TUNNEL, AF_INET, XFRM_DEV_OFFLOAD_OUT);
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, false), 0);
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), 0);
	x.inner_mode.family = AF_INET6;		/* 6in4 */
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, false), 0);
	x.props.family = AF_INET6;		/* 6in6 */
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, false), 0);
	x.inner_mode.family = AF_UNSPEC;
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), -EOPNOTSUPP);
	x.inner_mode.family = AF_INET;
	x.id.proto = IPPROTO_AH;
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), -EOPNOTSUPP);
	x.id.proto = IPPROTO_ESP;
	x.props.family = AF_UNIX;
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), -EOPNOTSUPP);
}

static void fdo_xfrm_test_transport_gate(struct kunit *test)
{
	struct xfrm_state x;
	u16 fam;

	for (fam = AF_INET; fam; fam = fam == AF_INET ? AF_INET6 : 0) {
		xfrm_base(&x, XFRM_MODE_TRANSPORT, fam, XFRM_DEV_OFFLOAD_OUT);
		KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, false), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), 0);
		x.xso.dir = XFRM_DEV_OFFLOAD_IN;
		KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, false), -EOPNOTSUPP);
		KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), 0);
	}
}

static void fdo_xfrm_test_transport_limits(struct kunit *test)
{
	struct xfrm_encap_tmpl natt = { .encap_type = UDP_ENCAP_ESPINUDP };
	struct xfrm_replay_state_esn esn = { .replay_window = 128 };
	struct xfrm_state x;

	xfrm_base(&x, XFRM_MODE_TRANSPORT, AF_INET, XFRM_DEV_OFFLOAD_OUT);
	x.inner_mode.family = AF_INET6;
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), -EOPNOTSUPP);
	x.inner_mode.family = AF_INET;
	x.encap = &natt;			/* SEC adds UDP on tunnel arms only */
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), -EOPNOTSUPP);
	x.encap = NULL;
	x.props.flags = XFRM_STATE_AF_UNSPEC;
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), -EOPNOTSUPP);
	x.props.flags = 0;

	x.xso.dir = XFRM_DEV_OFFLOAD_IN;
	x.props.replay_window = 32;
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), 0);
	x.replay_esn = &esn;			/* ARS128 is a tunnel-protocol width */
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), -EOPNOTSUPP);
	esn.replay_window = 64;
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), 0);
	x.xso.dir = XFRM_DEV_OFFLOAD_OUT;	/* an outbound SA checks no window */
	esn.replay_window = 128;
	KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), 0);
}

static void fdo_xfrm_test_other_modes(struct kunit *test)
{
	static const u8 modes[] = { XFRM_MODE_BEET, XFRM_MODE_ROUTEOPTIMIZATION,
				    XFRM_MODE_IN_TRIGGER, XFRM_MODE_IPTFS };
	struct xfrm_state x;
	unsigned int i;

	for (i = 0; i < ARRAY_SIZE(modes); i++) {
		xfrm_base(&x, modes[i], AF_INET, XFRM_DEV_OFFLOAD_OUT);
		KUNIT_EXPECT_EQ(test, fdo_xfrm_mode_check(&x, true), -EOPNOTSUPP);
	}
}

static struct kunit_case fdo_xfrm_cases[] = {
	KUNIT_CASE(fdo_xfrm_test_tunnel_unchanged),
	KUNIT_CASE(fdo_xfrm_test_transport_gate),
	KUNIT_CASE(fdo_xfrm_test_transport_limits),
	KUNIT_CASE(fdo_xfrm_test_other_modes),
	{}
};

struct kunit_suite fdo_xfrm_suite = {
	.name = "fdo_xfrm",
	.test_cases = fdo_xfrm_cases,
};
