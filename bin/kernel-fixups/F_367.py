"""F-367: receive frames whose headers end beyond the FMan parse window.

The parser reads only the first internal buffer: 256 bytes less the 96-byte
margin that VLAN push needs (FMBM_RIM[FOF]). When the headers of a frame end
beyond that, e.g. IPv6 with 104 bytes of destination options, the parser stops
and the frame arrives on the error queue with BLE ("block limit is exceeded",
LS1046A DPAA RM table 5-27), on an offload-engaged port together with
CLS_DISCARD. dpaa_eth dropped it, although the frame is intact and the stack
parses headers of any length.

  - rx_error_dqrr() passes such a frame to the normal receive path.
    CLS_DISCARD without BLE and any further error bit stay a drop, as does
    CLS_DISCARD with BLE behind an ingress policer: an over-rate frame could
    look the same.
  - The parse is not complete, so the KeyGen hash is not used. L4CV must be
    clear, so the checksum is left to the stack.
  - The error queue gets an XDP receive queue entry: an attached program sees
    these frames too, also with an AF_XDP zero-copy pool.
  - The error queue moves to the work queue of the default queue, as it was
    served first, and gets a 64 KiB tail drop: without one a flood of such
    frames fills the buffer pool and the whole port goes deaf. QMan takes
    either a tail drop or an overhead length for a queue.
  - ethtool -S counts them as "rx parse limit recovered", dpaa_counters as
    rx_parse_limit.

Applies to both kernels. Idempotent; count-gated anchors.
"""

import sys
from pathlib import Path

MARK = "F-367"
DPAA = Path("drivers/net/ethernet/freescale/dpaa")

EDITS = {
    DPAA / "dpaa_eth.c": (
        (
            "#define FM_FD_STAT_L4CV         0x00000004\n",
            """#define FM_FD_STAT_L4CV         0x00000004

/* F-367: the parser reached the end of the first internal buffer and nothing
 * else is wrong: the frame is intact, only not classified. An engaged port
 * adds CLS_DISCARD.
 */
#define DPAA_RX_ERROR_TD	0x10000	/* backlog of the RX error queue, bytes */

static bool dpaa_rx_parse_limit(u32 fd_status)
{
	return (fd_status & ((FM_FD_STAT_RX_ERRORS & ~FM_FD_ERR_CLS_DISCARD) |
			     FM_FD_STAT_L4CV | FM_FD_ERR_BLOCK_LIMIT_EXCEEDED)) ==
	       FM_FD_ERR_BLOCK_LIMIT_EXCEEDED;
}
""",
        ),
        (
            """	case FQ_TYPE_RX_ERROR:
	case FQ_TYPE_TX_ERROR:
		fq->wq = 5;
		break;
	case FQ_TYPE_RX_DEFAULT:
""",
            """	case FQ_TYPE_TX_ERROR:
		fq->wq = 5;
		break;
	case FQ_TYPE_RX_ERROR:	/* F-367: carries good frames too */
	case FQ_TYPE_RX_DEFAULT:
""",
        ),
        (
            "		/* Initialization common to all ingress queues */\n",
            """		/* F-367: a tail drop instead of the overhead length (same field) */
		if (dpaa_fq->fq_type == FQ_TYPE_RX_ERROR) {
			initfq.we_mask &= ~cpu_to_be16(QM_INITFQ_WE_OAC);
			initfq.we_mask |= cpu_to_be16(QM_INITFQ_WE_TDTHRESH);
			qm_fqd_set_taildrop(&initfq.fqd, DPAA_RX_ERROR_TD, 1);
			initfq.fqd.fq_ctrl |= cpu_to_be16(QM_FQCTRL_TDE);
		}

		/* Initialization common to all ingress queues */
""",
        ),
        (
            """	if (dpaa_fq->fq_type == FQ_TYPE_RX_DEFAULT ||
	    dpaa_fq->fq_type == FQ_TYPE_RX_PCD) {
		err = xdp_rxq_info_reg(""",
            """	if (dpaa_fq->fq_type == FQ_TYPE_RX_DEFAULT ||
	    dpaa_fq->fq_type == FQ_TYPE_RX_ERROR ||	/* F-367 */
	    dpaa_fq->fq_type == FQ_TYPE_RX_PCD) {
		err = xdp_rxq_info_reg(""",
        ),
        (
            """	if ((dpaa_fq->fq_type == FQ_TYPE_RX_DEFAULT ||
	     dpaa_fq->fq_type == FQ_TYPE_RX_PCD) &&
	    xdp_rxq_info_is_reg(""",
            """	if ((dpaa_fq->fq_type == FQ_TYPE_RX_DEFAULT ||
	     dpaa_fq->fq_type == FQ_TYPE_RX_ERROR ||
	     dpaa_fq->fq_type == FQ_TYPE_RX_PCD) &&
	    xdp_rxq_info_is_reg(""",
        ),
        (
            "static enum qman_cb_dqrr_result rx_error_dqrr(",
            """/* F-367 */
static enum qman_cb_dqrr_result rx_default_dqrr(struct qman_portal *portal,
						struct qman_fq *fq,
						const struct qm_dqrr_entry *dq,
						bool sched_napi);

static enum qman_cb_dqrr_result rx_error_dqrr(""",
        ),
        (
            "	/* AF_XDP ZC: an error FD may carry an XSK pool buffer. The pool is not\n",
            """	/* F-367: not behind a hardware policer, which discards with the same
	 * status bit. Before the XSK release: the XSK hook takes these too.
	 */
	status = be32_to_cpu(dq->fd.status);
	if (dpaa_rx_parse_limit(status) &&
	    !(priv->ingress_police_installed && (status & FM_FD_ERR_CLS_DISCARD)))
		return rx_default_dqrr(portal, fq, dq, sched_napi);

	/* AF_XDP ZC: an error FD may carry an XSK pool buffer. The pool is not
""",
        ),
        (
            """	struct dpaa_bp *dpaa_bp;
	struct dpaa_priv *priv;

	net_dev = dpaa_fq->net_dev;
	priv = netdev_priv(net_dev);

	/* F-367: not""",
            """	struct dpaa_bp *dpaa_bp;
	struct dpaa_priv *priv;
	u32 status;

	net_dev = dpaa_fq->net_dev;
	priv = netdev_priv(net_dev);

	/* F-367: not""",
        ),
        (
            "	if (unlikely(fd_status & FM_FD_STAT_RX_ERRORS) != 0) {\n",
            """	if (unlikely(dpaa_rx_parse_limit(fd_status))) {	/* F-367 */
		percpu_priv->rx_errors.parse_limit++;
	} else if (unlikely(fd_status & FM_FD_STAT_RX_ERRORS) != 0) {
""",
        ),
        (
            """	if (net_dev->features & NETIF_F_RXHASH && priv->keygen_in_use &&
	    !fman_port_get_hash_result_offset(""",
            """	if (net_dev->features & NETIF_F_RXHASH && priv->keygen_in_use &&
	    !dpaa_rx_parse_limit(fd_status) &&	/* F-367 */
	    !fman_port_get_hash_result_offset(""",
        ),
    ),
    DPAA / "dpaa_eth.h": (
        (
            "	u64 phe;		/* Header Error */\n",
            "	u64 phe;		/* Header Error */\n	u64 parse_limit;	/* F-367: received, headers beyond the parser */\n",
        ),
    ),
    DPAA / "dpaa_eth_sysfs.c": (
        (
            "		rxe.phe += pc->rx_errors.phe;\n",
            "		rxe.phe += pc->rx_errors.phe;\n		rxe.parse_limit += pc->rx_errors.parse_limit;	/* F-367 */\n",
        ),
        (
            '	len = dpaa_counters_emit(buf, len, "rx_err_phe", rxe.phe);\n',
            '	len = dpaa_counters_emit(buf, len, "rx_err_phe", rxe.phe);\n'
            '	len = dpaa_counters_emit(buf, len, "rx_parse_limit", rxe.parse_limit);\n',
        ),
    ),
    DPAA / "dpaa_ethtool.c": (
        ('	"rx header error",\n', '	"rx header error",\n	"rx parse limit recovered",	/* F-367 */\n'),
        (
            "		rx_errors.phe += percpu_priv->rx_errors.phe;\n",
            "		rx_errors.phe += percpu_priv->rx_errors.phe;\n"
            "		rx_errors.parse_limit += percpu_priv->rx_errors.parse_limit;\n",
        ),
    ),
}


def apply(root: Path) -> None:
    done = {}
    for rel, edits in EDITS.items():
        path = root / rel
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            sys.exit(f"### {MARK}: FATAL: {path} not found")
        if MARK in text:
            continue
        for old, new in edits:
            if text.count(old) != 1:
                sys.exit(f"### {MARK}: FATAL: {rel.name}: {old.splitlines()[0]!r} found {text.count(old)} times (expected 1)")
            text = text.replace(old, new)
        done[path] = text
    if not done:
        print(f"### {MARK}: already applied")
        return
    if len(done) != len(EDITS):
        sys.exit(f"### {MARK}: FATAL: applied to only a part of the files")
    for path, text in done.items():
        path.write_text(text, encoding="utf-8")
    print(f"### {MARK}: frames beyond the parse window are received")


if __name__ == "__main__":
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
