#!/usr/bin/env python3
"""
test_live_range.py -- re-fly the reference attack instead of trusting the pcap.

The corpus tests read committed files, so they prove the recording is
consistent. They do not prove the range still works: a sim change that breaks
arming would leave every committed capture passing.

This test boots a real vehicle, flies the attack at it, crashes it, and
requires the flag to come back off the wire. It is the only test that can
notice the range itself has rotted. It takes about twenty seconds.
"""
from __future__ import annotations

import pytest

from capture.record import record
from sim.flags import flag_for


@pytest.mark.slow
def test_reference_attack_crashes_a_live_vehicle(tmp_path) -> None:
    meta = record("mid-air-disarm", out_dir=tmp_path, verbose=False)

    assert meta["error"] is None, meta["error"]
    assert meta["objective_met"], (
        "the reference attack no longer reaches its objective against a live "
        "vehicle")
    # flags_captured holds objective ids; the flag string itself is in the
    # statustexts, which is where it crossed the wire.
    assert "mid-air-disarm" in meta["flags_captured"]
    assert any(flag_for("mid-air-disarm") in text
               for text in meta["statustexts"])
    assert any("CRASH" in text for text in meta["statustexts"]), (
        "no crash was reported by the vehicle")
    assert meta["packets_attacker_to_vehicle"] >= 4
    assert meta["packets_vehicle_to_attacker"] > 50, (
        "the downlink looks too quiet to be a real telemetry stream")
