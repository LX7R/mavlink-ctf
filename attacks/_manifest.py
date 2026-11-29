#!/usr/bin/env python3
"""
_manifest.py -- the schema every attack in this repo declares.

An attack script that only *works* is half an artefact. The manifest is the
other half: it states which wire messages the attack touches, what has to be
true before it can work, what the vehicle is expected to answer, and what the
real-world impact is. That is what makes the capture in pcaps/ readable by
somebody who did not write the attack, and it is what the detections in detect/
are written against.

Keep `mav_msgs` and `mav_cmds` accurate. tests/test_corpus.py cross-checks them
against the frames that actually show up in the recorded pcap, so a manifest
that lies fails CI.
"""
from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Manifest:
    id: str                             # filename stem, also the pcap name
    objective: str | None               # sim/objectives.py id, or None if benign
    title: str
    impact: str                         # what it does to the airframe, plainly
    mav_msgs: tuple[int, ...]           # message ids the attacker TRANSMITS
    mav_cmds: tuple[int, ...] = ()      # MAV_CMD values inside COMMAND_LONG
    preconditions: tuple[str, ...] = ()
    expected_ack: str = ""
    class_ref: str = ""                 # CVE / paper / advisory this mirrors
    author: str = "LX7R"
    benign: bool = False                # true = false-positive control traffic
    mode: str = "run"                   # run | fix | write (see sim/objectives)
    todo: bool = False                  # true = still an exercise, not finished
    notes: str = ""
    tags: tuple[str, ...] = field(default_factory=tuple)
