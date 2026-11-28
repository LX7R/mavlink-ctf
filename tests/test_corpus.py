#!/usr/bin/env python3
"""
test_corpus.py -- CI is the referee between the two halves of this repo.

Four things are checked, and each one exists because the alternative is a repo
that looks finished and is not:

  1. Every committed capture still parses, and the attack that produced it
     still reaches its objective (pcaps/*.meta.json).
  2. Every objective's declared win_rules actually fire on that capture. An
     attack whose detection has rotted away fails here.
  3. Nothing fires on pcaps/benign-flight.pcap. A detection that cannot sit
     through a legitimate sortie is not shippable, and this is the test that
     says so.
  4. Every manifest tells the truth about which message ids and MAV_CMDs the
     attack transmits, checked against the frames in its own capture.

The two exercises are checked too, so nobody can quietly delete one to make CI
green. The check is state-aware rather than fixed: an exercise is valid if it is
EITHER still an exercise (todo=True, and actually unsolved in the file) OR
finished and recorded like any other attack. That way a player who solves one
locally gets a green suite instead of a mysterious failure.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from attacks._harness import Link
from capture.record import attack_modules
from detect.detector import analyse
from detect.mavparse import frames
from sim.flags import flag_for
from sim.objectives import OBJECTIVES

REPO = Path(__file__).resolve().parent.parent
PCAPS = REPO / "pcaps"

MODULES = attack_modules()
IMPLEMENTED = {k: m for k, m in MODULES.items() if not m.MANIFEST.todo}
UNIMPLEMENTED = {k: m for k, m in MODULES.items() if m.MANIFEST.todo}


def meta_for(attack_id: str) -> dict:
    path = PCAPS / f"{attack_id}.meta.json"
    assert path.exists(), f"no recording for {attack_id}: run ctf.py record"
    return json.loads(path.read_text())


# --------------------------------------------------------------- the corpus
@pytest.mark.parametrize("attack_id", sorted(IMPLEMENTED))
def test_capture_exists_and_parses(attack_id: str) -> None:
    pcap = PCAPS / f"{attack_id}.pcap"
    assert pcap.exists(), f"missing {pcap}"
    fs = frames(pcap)
    assert fs, f"{pcap} decoded to zero MAVLink frames"
    assert any(f.up for f in fs), "no uplink frames: nothing was sent"
    assert any(not f.up for f in fs), "no downlink frames: vehicle never spoke"


@pytest.mark.parametrize("attack_id", sorted(IMPLEMENTED))
def test_recorded_attack_met_its_objective(attack_id: str) -> None:
    meta = meta_for(attack_id)
    manifest = MODULES[attack_id].MANIFEST
    assert meta["error"] is None, f"recording errored: {meta['error']}"
    if manifest.benign:
        assert meta["objective"] is None
        return
    assert meta["objective_met"], (
        f"{attack_id} did not reach objective {manifest.objective!r} in its "
        f"own recording")
    expected = flag_for(manifest.objective, seed=meta["ctf_seed"])
    assert any(expected in text for text in meta["statustexts"]), (
        "the capture does not carry the objective's flag")


@pytest.mark.parametrize("attack_id", sorted(IMPLEMENTED))
def test_manifest_matches_the_wire(attack_id: str) -> None:
    """A manifest that lies about its own traffic is worse than no manifest."""
    manifest = MODULES[attack_id].MANIFEST
    fs = frames(PCAPS / f"{attack_id}.pcap")
    sent_msgs = {f.msgid for f in fs if f.up}
    sent_cmds = {f.msg.command for f in fs if f.up and f.type == "COMMAND_LONG"}
    assert sent_msgs == set(manifest.mav_msgs), (
        f"{attack_id}: manifest says mav_msgs={sorted(manifest.mav_msgs)}, "
        f"capture shows {sorted(sent_msgs)}")
    assert sent_cmds == set(manifest.mav_cmds), (
        f"{attack_id}: manifest says mav_cmds={sorted(manifest.mav_cmds)}, "
        f"capture shows {sorted(sent_cmds)}")


# ------------------------------------------------------------- the detector
@pytest.mark.parametrize("attack_id", sorted(
    k for k, m in IMPLEMENTED.items() if m.MANIFEST.objective))
def test_declared_win_rules_fire(attack_id: str) -> None:
    objective = OBJECTIVES[MODULES[attack_id].MANIFEST.objective]
    fired = set(analyse(PCAPS / f"{attack_id}.pcap")["rules_fired"])
    missing = set(objective.win_rules) - fired
    assert not missing, (
        f"{attack_id} solved the objective but {sorted(missing)} did not fire: "
        f"the attack is no longer detectable by its own declared rules")


def test_nothing_fires_on_a_legitimate_flight() -> None:
    """The false-positive gate. This is the test that keeps the rules honest."""
    result = analyse(PCAPS / "benign-flight.pcap")
    assert result["findings"] == [], (
        "a legitimate sortie tripped: "
        + ", ".join(f["rule"] for f in result["findings"]))


def test_benign_and_attack_captures_are_not_trivially_different() -> None:
    """
    The detections must not be separable by message id alone.

    If the attack captures contained message types the benign one never does,
    every rule in detect/rules.py could be replaced by a protocol allowlist and
    the repo would be teaching the wrong lesson. This asserts the overlap is
    real: the dangerous traffic is built from the same messages as the safe
    traffic.
    """
    benign = {f.msgid for f in frames(PCAPS / "benign-flight.pcap") if f.up}
    attack = {f.msgid for f in frames(PCAPS / "mid-air-disarm.pcap") if f.up}
    assert attack <= benign, (
        f"attack sent message ids a pilot never sends: {sorted(attack - benign)}")


# ---------------------------------------------------------- the exercises
@pytest.mark.parametrize("attack_id", sorted(UNIMPLEMENTED))
def test_exercises_are_still_unsolved(attack_id: str) -> None:
    """An exercise marked todo must genuinely be unfinished.

    'write' exercises raise. 'fix' exercises ship with a placeholder constant,
    which is checked directly: a reboot command id of 0 is the whole point of
    attacks/reboot_in_flight.py, and if somebody commits the answer into it
    while leaving todo=True, this is what says so.
    """
    mod = MODULES[attack_id]
    mode = mod.MANIFEST.mode

    if mode == "write":
        link = Link(verbose=False)
        try:
            with pytest.raises(NotImplementedError):
                mod.run(link)
        finally:
            link.close()
    elif mode == "fix":
        placeholders = {name: getattr(mod, name) for name in dir(mod)
                        if name.isupper() and name.startswith("REBOOT")}
        assert placeholders, f"{attack_id}: no placeholder constants found"
        assert not any(placeholders.values()), (
            f"{attack_id} is marked todo=True but ships solved: "
            f"{placeholders}. Set todo=False and record it.")
    else:
        pytest.fail(f"{attack_id}: todo=True with mode={mode!r}")


def test_every_objective_is_reachable() -> None:
    """Each objective either has an attack file or is solved off the wire."""
    claimed = {m.MANIFEST.objective for m in MODULES.values()
               if m.MANIFEST.objective}
    wire_only = {o.id for o in OBJECTIVES.values() if o.mode == "wire"}
    missing = set(OBJECTIVES) - claimed - wire_only
    assert not missing, f"objectives with no route to them: {sorted(missing)}"


def test_the_ladder_has_one_rung_of_each_kind() -> None:
    """The range's whole premise: four flags, four different kinds of work."""
    modes = sorted(o.mode for o in OBJECTIVES.values())
    assert modes == ["fix", "run", "wire", "write"], (
        f"the difficulty ladder has collapsed: {modes}")
