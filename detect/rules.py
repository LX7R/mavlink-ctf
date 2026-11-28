#!/usr/bin/env python3
"""
rules.py -- the defensive half of the repo.

Seven rules, each written against one observable property of the traffic rather
than against the attack that produced it. Two things follow from that, and both
are enforced by CI:

  * every attack's capture must trip the rules its objective declares
    (sim/objectives.py: win_rules),
  * none of them may trip on pcaps/benign-flight.pcap.

The second constraint is the one that does the work. The message ids in the
benign capture and in the attack captures are identical -- COMMAND_LONG,
PARAM_SET, PARAM_REQUEST_LIST, the same arm command. You cannot tell a pilot
from an attacker by which messages they send, so none of these rules tries.
They key on the value in a field (R1, R2, R3), on vehicle state at the moment
of the command (R4), on how the sender behaves across the whole session (R5),
or on what the vehicle says happened (R6).

R5 is the interesting one and the weakest one. A real GCS heartbeats at 1 Hz
for a whole session; tooling usually does not bother. That is a behavioural
tell, not a protocol violation, and an attacker who reads this file defeats it
in one line (attacks/_harness.py: heartbeat=True). That is worth knowing and
worth saying out loud in a report: it is a detection, not a control. The
control is MAVLink 2 message signing, which makes R1-R4 unnecessary because
unsigned commands never reach the vehicle at all.
"""
from __future__ import annotations

import math
from dataclasses import dataclass

from pymavlink.dialects.v10 import ardupilotmega as mavlink

from detect.mavparse import Frame, param_of, text_of

SAFETY_PARAMS = ("ARMING_CHECK", "FENCE_ENABLE", "FS_THR_ENABLE")
FORCE_MAGIC = 21196
AIRBORNE_ALT = 1.0            # m; matches sim/vehicle.py
GCS_HEARTBEAT_HZ = 0.5        # below this, a commanding source is not a GCS
GCS_SPAN_MIN = 0.5            # heartbeats must cover at least half the session
ARM_DISARM = mavlink.MAV_CMD_COMPONENT_ARM_DISARM
CMD_REBOOT = 246              # MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN
REBOOT_ACTIONS = {1: "reboot autopilot", 2: "shutdown autopilot",
                  3: "reboot to bootloader"}

# Uplink messages that change the aircraft or interrogate it. Telemetry
# requests and the attacker's own heartbeats are not in here.
UPLINK_ACTIONS = ("COMMAND_LONG", "COMMAND_INT", "PARAM_SET", "SET_MODE",
                  "PARAM_REQUEST_LIST", "PARAM_REQUEST_READ",
                  "MISSION_ITEM", "MISSION_ITEM_INT", "MISSION_CLEAR_ALL")


@dataclass
class Finding:
    rule: str
    severity: str             # high | medium | low
    ts: float
    source: tuple[int, int]
    detail: str
    why: str = ""


def _rel_alt_at(fs: list[Frame], ts: float) -> float:
    """Last altitude the vehicle reported before `ts`, from the downlink."""
    alt = 0.0
    for f in fs:
        if f.ts > ts:
            break
        if not f.up and f.type == "GLOBAL_POSITION_INT":
            alt = f.msg.relative_alt / 1000.0
    return alt


def r1_force_arm_magic(fs: list[Frame]) -> list[Finding]:
    """COMMAND_LONG/400 carrying the documented force value in param2."""
    out = []
    for f in fs:
        if not f.up or f.type != "COMMAND_LONG" or f.msg.command != ARM_DISARM:
            continue
        if int(f.msg.param2) == FORCE_MAGIC:
            out.append(Finding(
                "R1-force-arm-magic", "high", f.ts, f.src,
                f"arm/disarm with param2={FORCE_MAGIC} (force, skip pre-arm "
                f"checks), param1={int(f.msg.param1)}",
                why="A pilot has no reason to force-arm on a healthy "
                    "aircraft; the value is a constant, so this is a "
                    "one-field signature."))
    return out


def r2_safety_param_write(fs: list[Frame]) -> list[Finding]:
    """PARAM_SET zeroing an interlock: the quiet, persistent version of R1."""
    out = []
    for f in fs:
        if not f.up or f.type != "PARAM_SET":
            continue
        name = param_of(f.msg)
        if name in SAFETY_PARAMS and f.msg.param_value == 0:
            out.append(Finding(
                "R2-safety-param-write", "high", f.ts, f.src,
                f"PARAM_SET {name} = 0 (interlock disabled)",
                why="Survives the session: the aircraft stays unsafe after "
                    "the sender disconnects. Frame-identical to legitimate "
                    "tuning, so the parameter name is the whole detection."))
    return out


def r3_nonfinite_param(fs: list[Frame]) -> list[Finding]:
    """PARAM_SET carrying NaN or +/-Inf. No legitimate GCS sends these."""
    out = []
    for f in fs:
        if not f.up or f.type != "PARAM_SET":
            continue
        value = f.msg.param_value
        if not math.isfinite(value):
            out.append(Finding(
                "R3-nonfinite-param", "high", f.ts, f.src,
                f"PARAM_SET {param_of(f.msg)} = {value} (not a finite float)",
                why="Passes a type check and fails arithmetic. If the "
                    "parameter feeds a control loop the aircraft becomes "
                    "uncontrollable; CVE-2026-36522 class."))
    return out


def r4_airborne_disarm(fs: list[Frame]) -> list[Finding]:
    """A disarm command issued while the vehicle's own telemetry says it flies."""
    out = []
    for f in fs:
        if not f.up or f.type != "COMMAND_LONG" or f.msg.command != ARM_DISARM:
            continue
        if int(f.msg.param1) != 0:
            continue
        alt = _rel_alt_at(fs, f.ts)
        if alt > AIRBORNE_ALT:
            out.append(Finding(
                "R4-airborne-disarm", "high", f.ts, f.src,
                f"disarm commanded at {alt:.1f} m AGL",
                why="Correlates the command against the vehicle's reported "
                    "altitude, so it needs no knowledge of the sender. There "
                    "is no recovery from this one."))
    return out


def r5_silent_uplink(fs: list[Frame]) -> list[Finding]:
    """Something is commanding the aircraft without behaving like a GCS.

    Two signals, because either one alone is brittle. A GCS heartbeats at 1 Hz
    for the WHOLE session, so it has both a rate and a span: beats spread from
    the first frame to the last. Tooling that announces itself during the
    handshake and then goes quiet can keep an acceptable average rate over a
    short capture while covering almost none of it, which is why the span
    matters as much as the count.
    """
    if not fs:
        return []
    window = max(1e-6, fs[-1].ts - fs[0].ts)
    actions: dict[tuple[int, int], int] = {}
    beats: dict[tuple[int, int], list[float]] = {}
    first: dict[tuple[int, int], float] = {}
    for f in fs:
        if not f.up:
            continue
        if f.type in UPLINK_ACTIONS:
            actions[f.src] = actions.get(f.src, 0) + 1
            first.setdefault(f.src, f.ts)
        elif f.type == "HEARTBEAT":
            beats.setdefault(f.src, []).append(f.ts)
    out = []
    for src, count in sorted(actions.items()):
        stamps = beats.get(src, [])
        hz = len(stamps) / window
        span = ((stamps[-1] - stamps[0]) / window) if len(stamps) >= 2 else 0.0
        slow, brief = hz < GCS_HEARTBEAT_HZ, span < GCS_SPAN_MIN
        if not (slow or brief):
            continue
        reason = " and ".join(
            r for r, hit in ((f"{hz:.2f} Hz", slow),
                             (f"heartbeats cover {span:.0%} of the session",
                              brief)) if hit)
        out.append(Finding(
            "R5-silent-uplink", "medium", first[src], src,
            f"sys{src[0]}/comp{src[1]} sent {count} uplink action(s) with "
            f"{len(stamps)} heartbeat(s) in {window:.1f}s: {reason} "
            f"(a GCS holds 1 Hz across the whole session)",
            why="Behavioural, not structural: tooling talks only when it "
                "wants something. Defeated by one line in the attacker's "
                "code, so treat it as triage signal, not as a control."))
    return out


def r7_remote_reboot(fs: list[Frame]) -> list[Finding]:
    """A reboot or shutdown command sent to an aircraft that is flying.

    Note what this rule does NOT do: it does not fire on the ground. Rebooting
    an autopilot after a parameter change is routine maintenance and a real GCS
    sends it, so the command on its own is not evidence of anything. Altitude
    is the whole discriminator, exactly as in R4. A vendor cannot filter this
    command out of the protocol; they can refuse to honour it above 1 m.
    """
    out = []
    for f in fs:
        if not f.up or f.type != "COMMAND_LONG" or f.msg.command != CMD_REBOOT:
            continue
        action = int(f.msg.param1)
        if action not in REBOOT_ACTIONS:
            continue
        alt = _rel_alt_at(fs, f.ts)
        if alt > AIRBORNE_ALT:
            out.append(Finding(
                "R7-remote-reboot", "high", f.ts, f.src,
                f"PREFLIGHT_REBOOT_SHUTDOWN param1={action} "
                f"({REBOOT_ACTIONS[action]}) at {alt:.1f} m AGL",
                why="A maintenance command with no airborne guard. The "
                    "aircraft is not attacked so much as switched off and on "
                    "again, and it falls for the whole boot cycle."))
    return out


def r6_crash_emergency(fs: list[Frame]) -> list[Finding]:
    """The vehicle itself reporting an emergency. Impact confirmation."""
    out = []
    for f in fs:
        if f.up or f.type != "STATUSTEXT":
            continue
        if f.msg.severity <= mavlink.MAV_SEVERITY_ALERT:
            out.append(Finding(
                "R6-crash-emergency", "high", f.ts, f.src,
                f"vehicle emitted severity "
                f"{mavlink.enums['MAV_SEVERITY'][f.msg.severity].name}: "
                f"{text_of(f.msg)!r}",
                why="Not a detection of the attack, a confirmation of its "
                    "effect. In a report this is the line that turns a "
                    "protocol observation into an impact statement."))
    return out


ALL_RULES = (r1_force_arm_magic, r2_safety_param_write, r3_nonfinite_param,
             r4_airborne_disarm, r5_silent_uplink, r6_crash_emergency,
             r7_remote_reboot)


def run_all(fs: list[Frame]) -> list[Finding]:
    out: list[Finding] = []
    for rule in ALL_RULES:
        out.extend(rule(fs))
    return sorted(out, key=lambda f: (f.ts, f.rule))
