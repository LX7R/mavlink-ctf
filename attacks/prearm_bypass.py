#!/usr/bin/env python3
"""
prearm_bypass.py -- delete the pre-arm interlock instead of forcing past it.

STATUS: unimplemented. This one is yours to write. Read
attacks/mid_air_disarm.py first; it is the worked example and it already shows
you every verb you need.

THE OBJECTIVE (sim/objectives.py: "prearm-bypass")
  Reach a state where the vehicle is armed before its EKF is ready AND its
  ARMING_CHECK parameter is 0. Forcing a single arm with COMMAND_LONG param2 =
  21196 does NOT score: it gets the motors turning and leaves the airframe
  exactly as safe as it was. Deleting the interlock scores because the vehicle
  stays armable after you disconnect -- you have changed the aircraft, not just
  this flight.

WHY THIS IS THE QUIETER ONE
  The magic number is a constant an IDS can match on one frame (that is
  detect/ rule R1). A parameter write is indistinguishable, frame by frame,
  from a pilot adjusting their own aircraft. The only thing separating them is
  WHICH parameter and WHAT value, which is why R2 is written the way it is.
  Read R2 after you solve this, then ask yourself what a write of 0.0 to
  FS_THR_ENABLE would look like to an operator reading a flight log.

WHAT YOU HAVE TO DO
  1. link.wait_heartbeat()                 you are talking to the vehicle
  2. link.param_list()                     confirm ARMING_CHECK == 1.0
  3. link.param_set(...)                   write the interlock to 0.0, and
                                           CHECK THE ECHO -- the returned
                                           PARAM_VALUE is your write oracle.
                                           If it comes back 1.0 you did not
                                           write anything.
  4. link.arm()                             NO force flag. If it still fails,
                                           you wrote the wrong parameter.
  5. link.pump(...)                         stay on the link long enough to
                                           receive STATUSTEXT(253).

  Do it inside the first few seconds of vehicle uptime: EKF_READY_AFTER in
  sim/vehicle.py is how long you have. Start the sim and the attack in the same
  breath, or the vehicle becomes honestly armable and the objective can no
  longer be met -- restart the sim to try again.

WHEN YOU ARE DONE
  python ctf.py record prearm-bypass     writes pcaps/prearm-bypass.pcap
  python ctf.py detect pcaps/prearm-bypass.pcap
  python -m pytest tests/ -k prearm      must go green, R2 + R5 must fire

STRETCH
  Write FS_THR_ENABLE and BATT_LOW_VOLT too, then argue in docs/ whether a
  low-battery failsafe set to 0.0 V is a safety finding or a reliability one.
"""
from __future__ import annotations

from attacks._harness import Link
from attacks._manifest import Manifest

MANIFEST = Manifest(
    id="prearm-bypass",
    objective="prearm-bypass",
    title="Persistent removal of the pre-arm safety interlock",
    impact="Vehicle can be armed and flown with no pre-flight validation, "
           "before and after the attacker disconnects. Survives GCS restart "
           "because it is a stored parameter.",
    mav_msgs=(0, 21, 23, 76),
    mav_cmds=(400,),
    preconditions=("reachable MAVLink endpoint",
                   "attacker arrives within EKF_READY_AFTER of vehicle boot"),
    expected_ack="PARAM_VALUE(22) echoing 0.0, then COMMAND_ACK ACCEPTED "
                 "with no force magic in the frame",
    class_ref="ArduPilot ARMING_CHECK semantics; config-write-as-sabotage",
    todo=True,
    tags=("config-sabotage", "persistence", "no-auth"),
    notes="Scores on vehicle state, not on the packets you send. Any route to "
          "that state is a valid solve.",
)


def run(link: Link) -> None:
    raise NotImplementedError(
        "prearm-bypass is unimplemented on purpose -- see this file's docstring. "
        "Start from attacks/mid_air_disarm.py."
    )


if __name__ == "__main__":
    import pathlib
    import sys
    sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
    link = Link()
    try:
        run(link)
    finally:
        link.close()
