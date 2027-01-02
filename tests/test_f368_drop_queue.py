"""F-368: hardware drop rules use one shared parked queue, or drop_action.

Compiles the helper from the fixup (or from a kernel tree given as argument)
against QMan stubs."""

import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIR = Path("drivers/net/ethernet/freescale/dpaa")
spec = importlib.util.spec_from_file_location("F_368", ROOT / "bin/kernel-fixups/F_368.py")
F = importlib.util.module_from_spec(spec)
spec.loader.exec_module(F)

STUBS = r"""
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
typedef uint32_t u32; typedef uint16_t u16; typedef uint8_t u8;
#define GFP_KERNEL 0
#define QMAN_FQ_FLAG_NO_ENQUEUE 1
#define QMAN_FQ_FLAG_DYNAMIC_FQID 0x20
#define QM_INITFQ_WE_FQCTRL 1
#define QM_INITFQ_WE_TDTHRESH 2
#define QM_INITFQ_WE_DESTWQ 4
#define QM_FQCTRL_TDE 0x200
#define cpu_to_be16(x) (x)
struct fman_pcd_fe_flow_action { u32 rx_fqid; u8 drop_action; };
struct qm_fqd { u16 fq_ctrl; u32 td; int wq; };
struct qm_mcc_initfq { u16 we_mask; struct qm_fqd fqd; };
struct qman_fq { u32 fqid; };
static int locked, warned, creates, inits, frees, allocs, fail_alloc, fail_create, fail_init;
static struct qm_mcc_initfq got;
#define DEFINE_MUTEX(n) int n
#define mutex_lock(m) ((void)(m), assert(!locked), locked = 1)
#define mutex_unlock(m) ((void)(m), assert(locked), locked = 0)
#define pr_warn_once(...) (warned = 1)
static void *kept;
static void *kzalloc(size_t n, int f) { (void)f; if (fail_alloc) return NULL; allocs++; return kept = calloc(1, n); }
static void kfree(void *p) { frees++; free(p); }
static int qman_create_fq(u32 id, u32 flags, struct qman_fq *fq)
{ assert(!id && flags == (QMAN_FQ_FLAG_NO_ENQUEUE | QMAN_FQ_FLAG_DYNAMIC_FQID)); creates++; if (fail_create) return -1; fq->fqid = 0x2fd; return 0; }
static int qman_init_fq(struct qman_fq *fq, u32 flags, struct qm_mcc_initfq *o)
{ (void)fq; assert(!flags /* parked, never scheduled */); inits++; got = *o; return fail_init ? -5 : 0; }
static u32 qman_fq_fqid(struct qman_fq *fq) { return fq->fqid; }
static int qman_affine_channel(int cpu) { return 0x20 + cpu; }
static void qm_fqd_set_taildrop(struct qm_fqd *f, u32 v, int r) { (void)r; f->td = v + 1; }
static void qm_fqd_set_destwq(struct qm_fqd *f, int ch, int wq) { assert(ch == 0x20); f->wq = wq; }
"""

MAIN = r"""
int main(int argc, char **argv)
{
	struct fman_pcd_fe_flow_action a = { 9, 9 }, b = { 0 };
	int mode = atoi(argv[1]);
	(void)argc;
	fail_alloc = mode == 1; fail_create = mode == 2; fail_init = mode == 3;
	dpaa_set_drop_action(&a);
	fail_alloc = fail_create = fail_init = 0;
	dpaa_set_drop_action(&b);
	assert(!locked && a.rx_fqid == b.rx_fqid && a.drop_action == b.drop_action);
	if (!mode) {
		assert(a.rx_fqid == 0x2fd && !a.drop_action && !warned);
		assert(creates == 1 && inits == 1);
		assert(got.we_mask == 7 && got.fqd.fq_ctrl == QM_FQCTRL_TDE && got.fqd.td == 1);
	} else {
		assert(!a.rx_fqid && a.drop_action == 1 && warned);
		/* A failed init may still complete: that object must stay. */
		assert(frees == (mode == 2) && creates == (mode != 1));
	}
	if (allocs > frees)
		free(kept);
	return 0;
}
"""


def run(helper: str) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = Path(tmp) / "t.c", Path(tmp) / "t"
        src.write_text(STUBS + helper + MAIN)
        subprocess.run(["cc", "-std=gnu11", "-Wall", "-Wextra", "-Werror", "-fsanitize=address,undefined",
                        str(src), "-o", str(exe)], check=True)
        for mode in range(4):
            subprocess.run([str(exe), str(mode)], check=True)


def check_tree(tree: Path) -> None:
    eth = (tree / DIR / "dpaa_eth.c").read_text()
    tool = (tree / DIR / "dpaa_ethtool.c").read_text()
    i = eth.index("void dpaa_set_drop_action(")
    run(eth[i:eth.index("\n}\n", i) + 3])
    assert eth.count("dpaa_set_drop_action(&") == 1 and tool.count("dpaa_set_drop_action(&") == 2
    assert "drop_action = 1" not in eth + tool


def test_helper():
    run(F.HELPER)


def test_applies_once(tmp_path):
    (tmp_path / DIR).mkdir(parents=True)
    for name, edits in F.EDITS.items():
        (tmp_path / DIR / name).write_text("".join(old for old, _ in edits))
    F.apply(tmp_path)
    once = {n: (tmp_path / DIR / n).read_text() for n in F.EDITS}
    F.apply(tmp_path)
    assert once == {n: (tmp_path / DIR / n).read_text() for n in F.EDITS}
    assert "drop_action = 1" not in once["dpaa_ethtool.c"]


if __name__ == "__main__":
    check_tree(Path(sys.argv[1]))
    print("### F-368: drop queue verified")
