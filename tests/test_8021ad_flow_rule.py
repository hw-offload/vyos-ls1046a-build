"""fixes/4102: an 802.1ad tag reaches the driver as a push or a pop with its
protocol, never as an empty action, and fdo.ko refuses the pop.

With a kernel tree as argument: checks the patched source."""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PATCH = ROOT / "kernel/common/patches/fixes/4102-nf-flow-offload-8021ad-tags.patch"


def check_rule(src: str) -> None:
    fn = src[src.index("\nnf_flow_rule_route_common("):]
    fn = fn[:fn.index("\n}\n")]
    pop = fn[fn.index("if (tuple->encap[i].proto"):fn.index("FLOW_ACTION_VLAN_POP")]
    assert "ETH_P_8021AD" in pop, "802.1ad pop missing"
    assert "entry->vlan.proto = tuple->encap[i].proto;" in fn
    sw = fn[fn.index("switch (other_tuple->encap[i].proto)"):]
    assert re.search(r"case htons\(ETH_P_8021Q\):\s*case htons\(ETH_P_8021AD\):\s*entry->id = FLOW_ACTION_VLAN_PUSH", sw), "802.1ad push missing"
    assert re.search(r"default:.*?return -1;", sw, re.S), "unknown encapsulation leaves an empty action"


def test_staged_after_the_patch_it_follows():
    setup = (ROOT / "bin/ci-setup-kernel.sh").read_text()
    assert setup.index("4101-nf-flow-offload-tunnel-underlay.patch") < setup.index(PATCH.name)


def test_driver_refuses_an_8021ad_pop():
    drv = (ROOT / "kernel/fdo/oot-modules/fdo/fdo_flow_offload.c").read_text()
    pop = drv[drv.index("case FLOW_ACTION_VLAN_POP:"):]
    pop = pop[:pop.index("break;")]
    assert pop.index("act->vlan.proto == htons(ETH_P_8021AD)") < pop.index("fdo_intent_add_vlan(")


def check_path(src: str) -> None:
    """No flow without an output device: 7.x refuses it, fixes/4103 on 6.18."""
    fn = src[src.index("int nft_flow_route("):]
    fn = fn[:fn.index("\n}\n")]
    assert len(re.findall(r"nft_dev_forward_path\([^;]*?\) < 0\)\s*goto err_dst_release;", fn)) == 2


if __name__ == "__main__":
    check_rule((Path(sys.argv[1]) / "net/netfilter/nf_flow_table_offload.c").read_text())
    check_path((Path(sys.argv[1]) / "net/netfilter/nf_flow_table_path.c").read_text())
    print("### nf_flow_table_offload.c: 802.1ad tags reach the driver; no flow without an output device")
