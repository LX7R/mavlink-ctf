#!/usr/bin/env python3
"""
nan_poison.py -- put a value that is not a number into a live control loop.

STATUS: unimplemented. Yours to write. This is the most interesting one in the
repo and the only one that is a software bug rather than a missing credential.

THE OBJECTIVE (sim/objectives.py: "nan-poison")
  Destroy a flying vehicle without ever sending it a command. No arm, no
  disarm, no mode change while it is in the air -- one configuration write.

THE BUG CLASS
  PARAM_SET (23) carries a float32. The autopilot range-checks some parameters
  and type-checks the field, but IEEE-754 has values that pass both and are
  still not numbers: NaN, +Inf, -Inf. Push one into a rate-controller gain and
  the attitude solution stops converging -- every subsequent multiply poisons
  the output, the controller commands nonsense, and the airframe tumbles. This
  is the CVE-2026-36522 class (unauthenticated NaN in PARAM_SET against
  ArduPlane SITL). Note what the PoC author says about impact: denial of
  service in the simulator, silent integrity corruption on real hardware. It is
  not code execution, and claiming otherwise in a report gets you closed as
  informational.

  float("nan") in Python packs straight into the field. pymavlink will not stop
  you. Neither will the vehicle: look at sim/vehicle.py:_param_set and see that
  the only thing it does with a non-finite write is print a warning after
  accepting it.

WHAT YOU HAVE TO DO
  1. wait_heartbeat, then get it in the air. Copy the force-arm and the
     NAV_TAKEOFF out of mid_air_disarm.py; the range does not care how it got
     airborne, only where it is when your write lands.
  2. Confirm ATC_RAT_RLL_P reads 0.135 (PARAM_REQUEST_READ (20), or the list).
  3. link.param_set("ATC_RAT_RLL_P", float("nan")) while it is ABOVE
     AIRBORNE_ALT. On the ground nothing happens, which is itself worth
     understanding before you write the report.
  4. Watch ATTITUDE (30) and the EMERGENCY STATUSTEXT. DIVERGE_SECONDS in
     sim/vehicle.py is how long the airframe survives.
  5. Keep listening. The flag arrives with the crash, not with the write.

THINK ABOUT
  * The echoed PARAM_VALUE comes back as NaN, and NaN != NaN. If you write your
    oracle as `if echo == value`, it fails on a successful write. Use
    math.isnan(). This is a real trap and it is the reason _harness.isfinite()
    exists.
  * ARMING_CHECK can be written to 0 the same way, which lets you arm with no
    magic number at all and leaves the aircraft weakened after you disconnect.
    It earns no flag here, but try it and watch which detection rule changes.
  * Which parameters in sim/vehicle.py:DEFAULT_PARAMS are multiplied into a loop?
    Which are only compared? The second kind is much less interesting and
    knowing why is most of the finding.
  * Detection: R3 fires on any non-finite PARAM_SET. Could a legitimate GCS
    ever send one? Your answer belongs in docs/, because it is the whole
    argument for whether a vendor should range-check or reject.

WHEN YOU ARE DONE
  python ctf.py record nan-poison
  python ctf.py detect pcaps/nan-poison.pcap        R3 + R5 + R6 must fire
  python -m pytest tests/ -k nan
"""
from __future__ import annotations

from attacks._harness import Link
from attacks._manifest import Manifest

MANIFEST = Manifest(
    id="nan-poison",
    objective="nan-poison",
    title="Non-finite float into a live rate-controller gain",
    impact="Attitude controller diverges and the airframe tumbles out of "
           "controlled flight. On real hardware the same write silently "
           "corrupts stored tuning, so the next flight is also unsafe.",
    mav_msgs=(0, 20, 23, 76),
    mav_cmds=(400, 22),
    preconditions=("reachable MAVLink endpoint",
                   "vehicle airborne when the write lands"),
    expected_ack="PARAM_VALUE(22) echoing NaN -- the write is accepted, not "
                 "rejected",
    class_ref="CVE-2026-36522 class: unauthenticated non-finite PARAM_SET "
              "(ArduPlane SITL PoC). See docs/READING.md",
    mode="write",
    todo=True,
    tags=("input-validation", "ieee-754", "destructive", "cve-class"),
)


def run(link: Link) -> None:
    raise NotImplementedError(
        "nan-poison is unimplemented on purpose -- see this file's docstring. "
        "Mind the NaN != NaN trap in your write oracle."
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
