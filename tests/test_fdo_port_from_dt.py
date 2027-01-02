"""The CLI, the op-mode command and fdo-check must find an interface's FMan port
from its device-tree node. Names follow the front panel only after VyOS renames
the ports, so a fixed name table engages the wrong port on a live boot."""
import os
import re
import subprocess
from pathlib import Path
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[1]
CLI = ROOT / 'data/vyos-1x-100-offload-port-from-dt.patch'
SHOW = ROOT / 'data/vyos-1x-files/src/op_mode/show_offload.py'
CHECK = ROOT / 'board/scripts/fdo-check'
# MAC node -> RX port id, board/dts cell-index of its fsl,fman-ports
PORTS = {'e2000': 0x09, 'e8000': 0x0c, 'ea000': 0x0d, 'f0000': 0x10, 'f2000': 0x11}
# probe order, as on a live boot: eth0 is not the front panel's first port
PROBE = {'eth0': 'e2000', 'eth1': 'e8000', 'eth2': 'ea000', 'eth3': 'f0000', 'eth4': 'f2000'}


def sysfs(tmp_path):
    for name, mac in PROBE.items():
        node = tmp_path / f'dt/ethernet@{mac}'
        node.mkdir(parents=True)
        dev = tmp_path / f'net/{name}/device'
        dev.mkdir(parents=True)
        (dev / 'of_node').symlink_to(node)
    (tmp_path / 'net/dummy0').mkdir()
    return tmp_path / 'net'


def test_cli(tmp_path):
    net = sysfs(tmp_path)
    assert CLI.exists(), 'set_fdo_offload() still uses a fixed name table'
    new = [l[1:] for l in CLI.read_text().split('\n@@ ', 1)[1].splitlines()[1:]
           if l[:1] in ('+', ' ')]
    body = new[next(i for i, l in enumerate(new) if 'mac_port = {' in l):]
    body = body[:next(i for i, l in enumerate(body) if 'if port is None' in l)]
    code = compile('\n'.join(l[8:] for l in body).replace('/sys/class/net', str(net)),
                   str(CLI), 'exec')
    for name in (*PROBE, 'dummy0'):
        ns = {'os': os, 'self': SimpleNamespace(ifname=name)}
        exec(code, ns)
        want = f'0x{PORTS[PROBE[name]]:02x}' if name in PROBE else None
        assert ns['port'] == want


def test_show_offload(tmp_path):
    net = sysfs(tmp_path)
    src = SHOW.read_text()
    m = re.search(r"^_MAC_PORT = \{.*?^HW_PORT = [^\n]*\n", src, re.M | re.S)
    assert m, 'show_offload.py still uses a fixed name table'
    ns = {}
    exec('\n'.join(re.findall(r'^import \w+$', src, re.M)), ns)   # the module's own imports
    exec(m[0].replace('/sys/class/net', str(net)), ns)
    assert ns['HW_PORT'] == {n: PORTS[m] for n, m in PROBE.items()}


def test_fdo_check(tmp_path):
    net = sysfs(tmp_path)
    src = CHECK.read_text()
    m = re.search(r'^fdo_port_hex\(\) \{.*?^\}\n', src, re.M | re.S)
    assert m, 'fdo-check still uses a fixed name table'
    fn = m[0].replace('/sys/class/net', str(net))
    for name in (*PROBE, 'dummy0'):
        out = subprocess.run(['bash', '-c', fn + f'fdo_port_hex {name}'],
                             capture_output=True, text=True).stdout.strip()
        assert out == (f'0x{PORTS[PROBE[name]]:02x}' if name in PROBE else '')
