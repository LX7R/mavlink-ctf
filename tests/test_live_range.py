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

import socket
import subprocess
import sys
import time
from pathlib import Path

from capture.record import record
from sim.flags import flag_for

REPO = Path(__file__).resolve().parent.parent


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


@pytest.mark.slow
def test_aircraft_transmits_the_eavesdrop_flag_to_nobody() -> None:
    """Objective 1 is only solvable if the downlink really is on the wire.

    The aircraft transmits telemetry to the ground station's address whether or
    not anything is listening, and the eavesdrop flag rides in that stream. It
    must NOT be reachable on the command link, or an attacker who merely talks
    to the aircraft would be handed it without capturing anything.
    """
    port = 14571
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.settimeout(0.5)

    sim = subprocess.Popen(
        [sys.executable, "-m", "sim.vehicle", "--port", "14570",
         "--gcs-port", str(port), "--quiet", "--max-seconds", "25"],
        cwd=REPO)
    want = flag_for("eavesdrop").encode()
    seen, frames = False, 0
    try:
        # Run the whole window rather than stopping at the flag: the point is
        # that the flag is buried in a real telemetry stream, so the stream
        # itself has to be measured too.
        deadline = time.time() + 12
        while time.time() < deadline:
            try:
                data, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            frames += 1
            if want in data:
                seen = True
    finally:
        sim.terminate()
        try:
            sim.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sim.kill()
        sock.close()

    assert frames > 20, f"downlink is too quiet to be telemetry ({frames})"
    assert seen, "the eavesdrop flag never went out on the telemetry downlink"
