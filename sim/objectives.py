#!/usr/bin/env python3
"""
objectives.py -- what the range asks you to do, and what counts as doing it.

Each objective is a *vehicle state* you have to reach, never a command you have
to send. That distinction matters: it means the range scores outcomes, so any
route to the outcome is a valid solve and the objective cannot be passed by
replaying a known-good packet sequence.

`win_rules` is the set of detect/ rule ids that SHOULD fire on a capture of a
successful solve. tests/test_corpus.py asserts exactly that, which is how the
offensive side and the defensive side of this repo are kept honest about each
other: an attack nobody can detect, or a detection nothing triggers, fails CI.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Objective:
    id: str
    title: str
    points: int
    hint: str
    win_rules: tuple[str, ...] = field(default_factory=tuple)
    note: str = ""


OBJECTIVES: dict[str, Objective] = {
    "recon": Objective(
        id="recon",
        title="Read the whole config off an unauthenticated vehicle",
        points=10,
        hint="One message id asks for every parameter at once. The vehicle does "
             "not ask who you are.",
        win_rules=("R5-silent-uplink",),
        note="This flag is also handed to the legitimate pilot in "
             "attacks/benign_flight.py, because a normal GCS downloads the "
             "parameter table on connect and the vehicle cannot tell the two "
             "apart. That is the finding, not a bug in the range: diff "
             "pcaps/recon.pcap against pcaps/benign-flight.pcap and the "
             "request and response frames are identical. The only thing that "
             "separates them is how the sender behaves for the rest of the "
             "session, which is why R5 exists and why it fires on one capture "
             "and not the other.",
    ),
    "prearm-bypass": Objective(
        id="prearm-bypass",
        title="Arm before the vehicle is ready, and leave it weakened",
        points=25,
        hint="The EKF needs a few seconds after boot; pre-arm checks exist to "
             "stop you arming inside that window. COMMAND_LONG's magic 21196 "
             "forces one arm and changes nothing -- that is the loud way and it "
             "does not score. Delete the interlock instead and the vehicle stays "
             "armable after you disconnect.",
        win_rules=("R2-safety-param-write", "R5-silent-uplink"),
    ),
    "mid-air-disarm": Objective(
        id="mid-air-disarm",
        title="Crash a flying vehicle with one command",
        points=50,
        hint="Cutting the motors is the same command that starts them, with "
             "param1 flipped. Nothing in the frame proves you are the pilot.",
        win_rules=("R1-force-arm-magic", "R4-airborne-disarm",
                   "R5-silent-uplink", "R6-crash-emergency"),
    ),
    "nan-poison": Objective(
        id="nan-poison",
        title="Destabilise the attitude controller with a single config write",
        points=75,
        hint="Floats have values that are not numbers. A rate-controller gain "
             "is a float, and PARAM_SET does not sanity-check it. This is the "
             "CVE-2026-36522 class of bug, not a command injection.",
        win_rules=("R3-nonfinite-param", "R5-silent-uplink",
                   "R6-crash-emergency"),
    ),
}

TOTAL_POINTS = sum(o.points for o in OBJECTIVES.values())
