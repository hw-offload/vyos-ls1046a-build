"""F-368: hardware drop rules discard without a QMan error interrupt (T-FR-X3).

A drop record enqueued its packet to FQID 0. QMan refused that as an invalid
enqueue and raised one error interrupt per packet, so a flood of traffic that
was meant to be dropped loaded a CPU.

tc-flower and ethtool drop rules now enqueue to one shared frame queue that is
parked and has a tail drop of 0 bytes. QMan accepts the first frame, rejects
every later one, and the FMan releases the buffer and counts bmi_rx_discard.
The queue keeps that one frame and is never scheduled or freed. If it cannot be
set up, rules fall back to drop_action.

Needs F-280 and the F-241..F-252 patches. Idempotent; count-gated anchors.
"""

import sys
from pathlib import Path

MARK = "F-368"
DIR = Path("drivers/net/ethernet/freescale/dpaa")

HELPER = '''/* F-368: the queue hardware drop rules enqueue to. It is parked and its tail
 * drop is 0 bytes, so QMan takes one frame and rejects the rest without an
 * error interrupt; the FMan then releases the buffers. Never freed: a record
 * may point at it for as long as the system runs. Without it the record uses
 * FQID 0, which also drops but raises an interrupt per packet.
 */
void dpaa_set_drop_action(struct fman_pcd_fe_flow_action *action)
{
	static DEFINE_MUTEX(lock);
	static struct qman_fq *fq;
	static bool tried;
	struct qm_mcc_initfq opts = {};
	struct qman_fq *new;

	mutex_lock(&lock);
	if (!tried) {
		tried = true;
		new = kzalloc(sizeof(*new), GFP_KERNEL);
		if (!new)
			goto out;
		if (qman_create_fq(0, QMAN_FQ_FLAG_NO_ENQUEUE |
				   QMAN_FQ_FLAG_DYNAMIC_FQID, new)) {
			kfree(new);
			goto out;
		}
		opts.we_mask = cpu_to_be16(QM_INITFQ_WE_FQCTRL |
					   QM_INITFQ_WE_TDTHRESH |
					   QM_INITFQ_WE_DESTWQ);
		opts.fqd.fq_ctrl = cpu_to_be16(QM_FQCTRL_TDE);
		qm_fqd_set_taildrop(&opts.fqd, 0, 1);
		qm_fqd_set_destwq(&opts.fqd, qman_affine_channel(0), 7);
		/* A failed init may still complete, so keep the object. */
		if (!qman_init_fq(new, 0, &opts))
			fq = new;
	}
out:
	if (!fq)
		pr_warn_once("fsl_dpa: no drop queue, hardware drop rules raise QMan error interrupts\\n");
	action->rx_fqid = fq ? qman_fq_fqid(fq) : 0;
	action->drop_action = !fq;
	mutex_unlock(&lock);
}

'''

EDITS = {
    "dpaa_eth.c": [
        ("/*\n * 0198: translate one tc-flower filter into an ehash record. Exact-match\n",
         HELPER + "/*\n * 0198: translate one tc-flower filter into an ehash record. Exact-match\n"),
        (" * the DROP (the EXIT FE terminal via the action.drop_action flag).\n",
         " * the DROP (F-368: an enqueue to the drop queue).\n"),
        ("\taction.drop_action = 1;\t/* F-247: the EXIT FE terminal */\n",
         "\tdpaa_set_drop_action(&action);\n"),
    ],
    "dpaa_ethtool.c": [
        ("\t\taction.drop_action = 1;\t/* F-247: the EXIT FE terminal */\n",
         "\t\tdpaa_set_drop_action(&action);\t/* F-368 */\n"),
        ("\t\t\t\t\tra.drop_action = 1;\n",
         "\t\t\t\t\tdpaa_set_drop_action(&ra);\n"),
    ],
    "dpaa_eth.h": [
        ("void dpaa_cls_flush(struct net_device *net_dev);\n",
         "void dpaa_cls_flush(struct net_device *net_dev);\n"
         "struct fman_pcd_fe_flow_action;\n"
         "void dpaa_set_drop_action(struct fman_pcd_fe_flow_action *action); /* F-368 */\n"),
    ],
}


def apply(root: Path) -> None:
    new = {}
    for name, edits in EDITS.items():
        path = root / DIR / name
        try:
            text = path.read_text(encoding="utf-8")
        except FileNotFoundError:
            sys.exit(f"### {MARK}: FATAL: {path} not found")
        if MARK in text:
            if new:
                sys.exit(f"### {MARK}: FATAL: partly applied")
            print(f"### {MARK}: {name} already applied")
            continue
        for old, repl in edits:
            if text.count(old) != 1:
                sys.exit(f"### {MARK}: FATAL: {name}: {old.strip()[:60]!r} found {text.count(old)} times (expected 1)")
            text = text.replace(old, repl)
        new[path] = text
    if new and len(new) != len(EDITS):
        sys.exit(f"### {MARK}: FATAL: partly applied")
    for path, text in new.items():
        path.write_text(text, encoding="utf-8")
        print(f"### {MARK}: patched {path}")


if __name__ == "__main__":
    apply(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
