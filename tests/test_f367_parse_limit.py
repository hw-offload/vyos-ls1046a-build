#!/usr/bin/env python3
"""F-367: which error frames dpaa_eth receives, checked on the patched source.

Usage: test_f367_parse_limit.py <kernel tree>. The predicate is compiled from
the tree together with the tree's own status bits.
"""

import re
import subprocess
import sys
import tempfile
from pathlib import Path

FSL = Path("drivers/net/ethernet/freescale")
MAIN = r"""
int main(void)
{
	const u32 free = FM_FD_ERR_BLOCK_LIMIT_EXCEEDED;	/* port not engaged */
	const u32 ok = FM_FD_ERR_CLS_DISCARD | free;		/* engaged */
	u32 others = FM_FD_STAT_RX_ERRORS & ~FM_FD_ERR_CLS_DISCARD;
	int bad = 0, bit;

	bad |= free != 0x00000008 || ok != 0x00020008;	/* as captured on the board */
	bad |= !dpaa_rx_parse_limit(ok) || !dpaa_rx_parse_limit(free);
	bad |= dpaa_rx_parse_limit(0);
	bad |= dpaa_rx_parse_limit(FM_FD_STAT_L4CV);	/* a normal frame */
	bad |= dpaa_rx_parse_limit(FM_FD_ERR_CLS_DISCARD);	/* a wanted discard */
	bad |= dpaa_rx_parse_limit(ok | FM_FD_STAT_L4CV);
	for (bit = 0; bit < 32; bit++)
		if (others & (1u << bit))
			bad |= dpaa_rx_parse_limit(ok | 1u << bit) || dpaa_rx_parse_limit(free | 1u << bit);
	return bad;
}
"""


def body(text: str, head: str) -> str:
    start = text.index(head)
    return text[start : text.index("\n}\n", start)]


def main() -> None:
    root = Path(sys.argv[1])
    src = (root / FSL / "dpaa/dpaa_eth.c").read_text()
    fman = (root / FSL / "fman/fman.h").read_text()
    bits = "\n".join(re.findall(r"^#define FM_FD_(?:ERR|STAT)_\w+[ \t]+0x[0-9a-fA-F]+", fman + "\n" + src, re.M))
    if "FM_FD_STAT_L4CV" not in bits:
        bits += "\n" + re.search(r"^#define FM_FD_STAT_L4CV.*$", src + "\n" + fman, re.M)[0]
    errors = re.search(r"^#define FM_FD_STAT_RX_ERRORS(?:.*\\\n)+.*\n", src, re.M)[0]
    pred = body(src, "static bool dpaa_rx_parse_limit(") + "\n}\n"
    with tempfile.TemporaryDirectory() as tmp:
        c = Path(tmp) / "t.c"
        c.write_text(f"#include <stdbool.h>\ntypedef unsigned int u32;\n{bits}\n{errors}\n{pred}{MAIN}")
        subprocess.run(["cc", "-Wall", "-Werror", "-o", f"{tmp}/t", str(c)], check=True)
        if subprocess.run([f"{tmp}/t"]).returncode:
            sys.exit("F-367: the predicate accepts or refuses the wrong frames")

    err = body(src, "static enum qman_cb_dqrr_result rx_error_dqrr(struct qman_portal *portal,\n\t\t\t\t\t      struct")
    # the XSK hook must see these frames, so the dispatch comes before the XSK release
    dispatch = """	if (dpaa_rx_parse_limit(status) &&
	    !(priv->ingress_police_installed && (status & FM_FD_ERR_CLS_DISCARD)))
		return rx_default_dqrr(portal, fq, dq, sched_napi);
"""
    assert err.count("dpaa_rx_parse_limit(") == 1
    assert err.index("status = be32_to_cpu(dq->fd.status);") < err.index(dispatch) < err.index("rx_release(") < err.index("dpaa_rx_error(")
    rx = src[src.rindex("static enum qman_cb_dqrr_result rx_default_dqrr(") :]
    rx = rx[: rx.index("\n}\n")]
    assert rx.index("parse_limit++") < rx.index("rx_errors++") < rx.index("dpaa_run_xdp(")
    gate = rx.index("!dpaa_rx_parse_limit(fd_status) &&")
    assert gate < rx.index("hash_valid = true")
    for call in ("xdp_rxq_info_reg(", "xdp_rxq_info_unreg(&dpaa_fq->xdp_rxq);\n\n\tqman_destroy_fq"):
        at = src.index(call)
        assert "FQ_TYPE_RX_ERROR" in src[at - 260 : at], call
    init = src[src.index("Put all the ingress queues in our") : src.index("Initialization common to all ingress queues")]
    # one field holds the tail drop and the overhead length: the later write must win
    assert init.index("qm_fqd_set_oal(") < init.index("~cpu_to_be16(QM_INITFQ_WE_OAC)") < init.index("qm_fqd_set_taildrop(")
    assert """		if (dpaa_fq->fq_type == FQ_TYPE_RX_ERROR) {
			initfq.we_mask &= ~cpu_to_be16(QM_INITFQ_WE_OAC);
			initfq.we_mask |= cpu_to_be16(QM_INITFQ_WE_TDTHRESH);
			qm_fqd_set_taildrop(&initfq.fqd, DPAA_RX_ERROR_TD, 1);
			initfq.fqd.fq_ctrl |= cpu_to_be16(QM_FQCTRL_TDE);
""" in init
    wq = body(src, "static inline void dpaa_assign_wq(")
    assert re.search(r"case FQ_TYPE_RX_ERROR:.*\n\tcase FQ_TYPE_RX_DEFAULT:", wq)
    print("F-367: OK")


if __name__ == "__main__":
    main()
