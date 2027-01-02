"""Events that change where a hardware flow should go without a FIB event: a
nexthop object, and the VLANs or filtering of a bridge under a routed flow."""

import re
from pathlib import Path

FDO = Path(__file__).resolve().parents[1] / "kernel/fdo/oot-modules/fdo"
FLOW = (FDO / "fdo_flow_offload.c").read_text()


def _fn(src: str, name: str) -> str:
    m = re.search(rf"^(?:static )?[\w ]+\*?{name}\([^;{{]*\)\n\{{.*?^\}}\n", src, re.M | re.S)
    assert m, name
    return m.group()


def test_nexthop_change_flushes_after_the_change():
    fn = _fn(FLOW, "fdo_nexthop_event")
    assert "NEXTHOP_EVENT_REPLACE" in fn and "NEXTHOP_EVENT_DEL" in fn
    # called before the kernel changes the object: the worker waits for rtnl
    assert fn.index("WRITE_ONCE(fdo_fibchg_wait_rtnl, true);") < fn.index("fdo_fibchg_queue(0, NULL, 0, 0, true);")
    assert FLOW.count("register_nexthop_notifier(&init_net, &fdo_nexthop_nb") == 2
    assert re.search(r"xchg\(&fdo_fibchg_wait_rtnl, false\)\)[^;]*?rtnl_lock\(\);\s*rtnl_unlock\(\);", FLOW, re.S)


def test_bridge_vlan_change_flushes_the_ports_flows():
    fn = _fn(FLOW, "fdo_flow_bridge_vlan_change")
    assert fn.index("WRITE_ONCE(fdo_devchg_wait_rtnl, true);") < fn.index("fdo_devchg_queue_bridge_lowers(br);")
    note = _fn((FDO / "fdo_bridge.c").read_text(), "fdo_bridge_blocking_notifier")
    assert note.count("fdo_flow_bridge_vlan_change(") == 2
    assert re.search(r"SWITCHDEV_OBJ_ID_PORT_VLAN\) \{\s*fdo_flow_bridge_vlan_change\(obj->info\.dev\);", note)
    assert re.search(r"ATTR_ID_BRIDGE_VLAN_FILTERING:\s*case SWITCHDEV_ATTR_ID_BRIDGE_VLAN_PROTOCOL:\s*fdo_flow_bridge_vlan_change", note)
