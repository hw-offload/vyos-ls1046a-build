"""pcd-snapshot: the adaptive RX margin is no drift, any other FMBM_REBM change is."""

from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

PATH = Path(__file__).resolve().parents[1] / "board/scripts/pcd-snapshot"
loader = SourceFileLoader("pcd_snapshot", str(PATH))
mod = module_from_spec(spec_from_loader(loader.name, loader))
loader.exec_module(mod)


def test_adaptive_alignment():
    assert mod.rebm_align_only("0x01040000", "0x01000000")
    assert mod.rebm_align_only("0x01000000", "0x01040000")


def test_other_changes_are_drift():
    assert not mod.rebm_align_only("0x01000000", "0x00000000")
    assert not mod.rebm_align_only("0x01000000", "0x01080000")
    assert not mod.rebm_align_only("0x01000000", "0x01040040")
    assert not mod.rebm_align_only("0x01000000", "0x03040000")
