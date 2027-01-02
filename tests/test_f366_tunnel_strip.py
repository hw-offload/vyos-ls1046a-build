"""Host gate for F-366 (REMOVE_FIRST_IP_HDR 0x19, checked inserts, strip class).

  - CLI gate against a staged tree: ``python3 tests/test_f366_tunnel_strip.py <kernel-tree>``
  - pytest: the same on KERNEL_TREE or work/assembled/linux when it has F-366.

The tree's record builder is compiled and its records are checked byte by byte.
bin/test-f332-miss-rss.py runs the parser programs.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

try:
    import pytest
    pytestmark = pytest.mark.host
except ImportError:
    pytest = None
ROOT = Path(__file__).resolve().parents[1]
PCD_H = "include/linux/fsl/fman_pcd.h"
PCD_C = "drivers/net/ethernet/freescale/fman/fman_pcd.c"
BUILDER_END = "\t/* F-175: separate per-flow FE context buffer"


def _struct(text: str, name: str) -> str:
    m = re.search(rf"^struct {name} \{{.*?^\}}[^;\n]*;\n", text, re.M | re.S)
    assert m, f"missing struct {name}"
    return m[0]


def build(tree: Path, work: Path) -> str:
    """Compile and run the harness; returns the records older than F-366."""
    pcd = (tree / PCD_C).read_text()
    hdr = (tree / PCD_H).read_text()
    names = ("FMAN_PCD_VLANF_", "FMAN_PCD_NATF_", "FMAN_PCD_NATPT_", "FMAN_EHASH_",
             "FMAN_FE_CTX_SIZE", "FMAN_PCD_FE_ROUTED_KEY_SIZE")
    start = pcd.rindex("static int fman_pcd_ehash_add_key(struct fman_pcd_ehash_table *t,")
    end = pcd.index(BUILDER_END, start)
    top = re.sub(r"\\\n", " ", hdr + pcd[:start])
    defs = {}
    for m in re.finditer(r"^#define (\w+)[ \t]+(.+)$", top, re.M):
        if m[1].startswith(names):
            defs[m[1]] = re.sub(r"/\*.*", "", m[2])
    text = "".join(f"#define {k} {v}\n" for k, v in defs.items())
    for name in ("fman_pcd_nat_params", "fman_pcd_vlan_params"):
        text += _struct(hdr + pcd, name)
    for name in re.findall(r"^struct (fman_ehash_\w+) \{", pcd, re.M):
        text += _struct(pcd, name)
    (work / "record_defs.h").write_text(text)
    (work / "record_body.h").write_text(
        pcd[start:end] + "\trec_end = param_end;\n\t(void)old_cu; (void)enq_off;\n"
        "\tfree(flow);\n\treturn 0;\n}\n")
    exe = work / "record"
    subprocess.run(["cc", "-std=gnu11", "-O1", "-Wall", "-Wextra", "-Werror",
                    "-Wno-unused-parameter", "-Wno-address-of-packed-member",
                    "-Wno-maybe-uninitialized",
                    "-fsanitize=address,undefined", "-fno-sanitize-recover=all",
                    *(["-DF366"] if "F-366" in pcd else []),
                    "-I", str(work), str(ROOT / "tests/dut/fman_tnl_record.c"),
                    "-o", str(exe)], check=True)
    return subprocess.run([str(exe)], check=True, capture_output=True, text=True).stdout


def check_tree(tree: Path) -> str:
    assert "F-366" in (tree / PCD_C).read_text(), "F-366 is not applied"
    with tempfile.TemporaryDirectory(prefix="f366-") as td:
        out = build(tree, Path(td))
    rcs = {line.split()[0]: int(line.split()[1]) for line in out.splitlines()}
    assert len(rcs) == 9 and not any(rcs.values()), rcs
    return out


def check_registration() -> None:
    setup = (ROOT / "bin/ci-setup-kernel.sh").read_text()
    assert setup.index('kernel-fixups/F_365.py"') < setup.index('kernel-fixups/F_366.py"')
    assert 'tests/test_f366_tunnel_strip.py" "$(pwd)"' in setup
    assert "F_366.py" in json.loads(
        (ROOT / "bin/kernel-fixups/manifest.json").read_text())["active"]


def test_records():
    tree = Path(os.environ.get("KERNEL_TREE", ROOT / "work/assembled/linux"))
    if not (tree / PCD_C).is_file() or "F-366" not in (tree / PCD_C).read_text():
        pytest.skip("no kernel tree with F-366; the CLI gate checks the CI tree")
    check_tree(tree)


def test_fixup_is_registered_in_ci():
    check_registration()


if __name__ == "__main__":
    check_tree(Path(sys.argv[1]) if len(sys.argv) > 1 else Path.cwd())
    check_registration()
    print("### F-366: tunnel strip and checked insert records verified")
