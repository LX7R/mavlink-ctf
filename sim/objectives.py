#!/usr/bin/env python3
"""
objectives.py -- four flags, four different kinds of work.

The ladder is the design. Each rung asks for something the rung below it did
not, so finishing the range means you can do four separate things, not the same
thing four times:

  1. eavesdrop         read the wire            no script exists. capture the
                       drone's telemetry and find the flag in it.
  2. mid-air-disarm    run it                   the script is written. read it,
                       run it, watch the aircraft die.
  3. reboot-in-flight  fix it                   the script is written and
                       WRONG. you work out what it should have sent.
  4. nan-poison        write it                 an empty file and a brief.

Objectives score a VEHICLE STATE, never a packet sequence, so there is nothing
to replay and any route to the state counts. `win_rules` is the set of detect/
rule ids that must fire on a capture of a successful solve; CI asserts it, which
is what keeps the offensive and defensive halves of the repo honest about each
other.
"""
from __future__ import annotations

from dataclasses import dataclass, field

# How the player is expected to get this flag. Shown by `ctf.py objectives`.
MODES = {
    "wire":  "READ THE WIRE   no script: capture the traffic and read it",
    "run":   "COPY-PASTE      the script is written, just run it",
    "fix":   "FIX THE SCRIPT  the script runs and fails. make it work",
    "write": "FROM SCRATCH    empty file, your code",
}


@dataclass(frozen=True)
class Objective:
    id: str
    title: str
    points: int
    mode: str
    hint: str
    win_rules: tuple[str, ...] = field(default_factory=tuple)
    note: str = ""


OBJECTIVES: dict[str, Objective] = {
    "eavesdrop": Objective(
        id="eavesdrop",
        title="Read something off the drone's telemetry that you were never sent",
        points=10,
        mode="wire",
        hint="The aircraft transmits to its ground station constantly, in the "
             "clear, whether or not anyone is listening. You are not the ground "
             "station. Capture the link and read what goes past: "
             "`python ctf.py listen`, then open the capture in Wireshark with "
             "wireshark/mavlink_ctf.lua loaded. Without the dissector every "
             "frame says 'Data' and you will find nothing.",
        note="MAVLink has no encryption. Position, battery, mode, status "
             "messages and anything the firmware prints go out readable to "
             "anyone within radio range or on the same network. This flag is "
             "that fact, with nothing clever attached.",
    ),
    "mid-air-disarm": Objective(
        id="mid-air-disarm",
        title="Crash a flying aircraft with one command",
        points=25,
        mode="run",
        hint="Already written: `python ctf.py attack mid-air-disarm`. Read the "
             "file first. It is the template for the two you have to write.",
        win_rules=("R1-force-arm-magic", "R4-airborne-disarm",
                   "R5-silent-uplink", "R6-crash-emergency"),
    ),
    "reboot-in-flight": Objective(
        id="reboot-in-flight",
        title="Restart the flight controller while the aircraft is airborne",
        points=50,
        mode="fix",
        hint="attacks/reboot_in_flight.py gets the aircraft into the air and "
             "then sends the wrong command, so the vehicle refuses it. Your job "
             "is the command itself. Do not guess the number: pymavlink already "
             "ships the whole enum, so go and read it. "
             "`python -c \"from pymavlink.dialects.v10 import ardupilotmega as m; "
             "print([e.name for e in m.enums['MAV_CMD'].values()])\"` and look "
             "for the one that reboots an autopilot. Then read what its "
             "parameters mean at https://mavlink.io/en/messages/common.html -- "
             "sending the right command with the wrong param1 gets you nothing.",
        win_rules=("R5-silent-uplink", "R6-crash-emergency",
                   "R7-remote-reboot"),
        note="A reboot on the ground is an inconvenience. The same command "
             "sent to an aircraft at altitude is a total power loss: the "
             "controller stops flying it for several seconds, and it does not "
             "have several seconds.",
    ),
    "nan-poison": Objective(
        id="nan-poison",
        title="Destroy a flying aircraft without sending it a single command",
        points=75,
        mode="write",
        hint="attacks/nan_poison.py is empty apart from the brief. One "
             "configuration write, no arm, no disarm, no mode change. Floats "
             "have values that are not numbers and PARAM_SET does not check "
             "for them. CVE-2026-36522 class.",
        win_rules=("R3-nonfinite-param", "R5-silent-uplink",
                   "R6-crash-emergency"),
    ),
}

TOTAL_POINTS = sum(o.points for o in OBJECTIVES.values())
