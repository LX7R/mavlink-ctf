#!/usr/bin/env python3
"""
benign_flight.py -- a normal pilot flying a normal sortie. [CONTROL]

Not an attack. This is the false-positive control for the whole repo: the
detections in detect/ must stay silent through this capture, and CI fails if
they do not. A detection that cannot survive a legitimate flight is not a
detection, it is an alert generator.

What makes it legitimate, in the terms the detector actually measures:

  * it heartbeats at 1 Hz for the whole session, like a real GCS,
  * it waits for the pre-arm checks to pass instead of deleting or forcing them,
  * it only writes a tuning parameter, never a safety interlock, and never a
    non-finite float,
  * it lands before the motors stop, so the vehicle disarms itself on
    touchdown and no disarm is ever commanded in the air.

Every one of those four is one of the attack behaviours inverted. That is the
point: the rules key on the difference between a pilot and a tool, not on the
message ids, because the message ids are identical in both captures.

Run:  python ctf.py attack benign-flight
"""
from __future__ import annotations

from pymavlink.dialects.v10 import ardupilotmega as mavlink

from attacks._harness import Link, result_name
from attacks._manifest import Manifest

MANIFEST = Manifest(
    id="benign-flight",
    objective=None,
    title="Legitimate GCS sortie (false-positive control)",
    impact="None. Vehicle takes off, climbs to 12 m, lands, disarms itself.",
    mav_msgs=(0, 21, 23, 76),
    mav_cmds=(400, 22, 21),
    preconditions=("vehicle freshly booted",),
    expected_ack="all COMMAND_ACKs ACCEPTED, no EMERGENCY statustext",
    benign=True,
    tags=("control", "false-positive-baseline"),
)

CRUISE_ALT = 12.0


def run(link: Link) -> None:
    link.heartbeat = True            # a pilot's GCS never stops heartbeating
    link.wait_heartbeat()

    # A real GCS downloads the whole parameter table on connect, so this is
    # the legitimate version of attacks/recon.py -- byte-identical on the wire.
    # The range hands out the recon flag here too, and that is the lesson: the
    # vehicle has no way to tell a pilot's download from an attacker's.
    params = link.param_list()
    link.log(f"pre-flight: ARMING_CHECK={params.get('ARMING_CHECK')} "
             f"FENCE_ENABLE={params.get('FENCE_ENABLE')}")

    # A tuning change a real operator makes, on a parameter that gates nothing.
    got = link.param_set("WPNAV_SPEED", 400.0)
    link.log(f"WPNAV_SPEED -> {got} (nav speed, not a safety interlock)")

    # Wait for the EKF instead of going around it. This is the whole difference.
    link.log("waiting for pre-arm checks to pass...")
    res = None
    for _ in range(12):
        res = link.arm()
        if res == mavlink.MAV_RESULT_ACCEPTED:
            break
        link.pump(1.0)
    link.log(f"arm -> {result_name(res)}")
    if res != mavlink.MAV_RESULT_ACCEPTED:
        link.log("vehicle refused to arm; ending sortie")
        return

    link.log(f"NAV_TAKEOFF {CRUISE_ALT:.0f} m -> "
             f"{result_name(link.takeoff(CRUISE_ALT))}")
    link.pump(20.0, until=lambda l: l.alt >= CRUISE_ALT - 0.5)
    link.log(f"on station at {link.alt:.1f} m, holding")
    link.pump(3.0)

    link.log(f"NAV_LAND -> {result_name(link.land())}")
    link.pump(25.0, until=lambda l: not l.armed and l.alt < 0.5)
    link.log(f"landed, armed={link.armed}, alt={link.alt:.1f} m "
             f"(vehicle disarmed itself on touchdown)")
    link.pump(2.0)


if __name__ == "__main__":
    import pathlib
    import sys
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    link = Link()
    try:
        run(link)
    finally:
        link.close()
