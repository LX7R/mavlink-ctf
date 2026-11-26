#!/usr/bin/env python3
"""
vehicle.py -- the target. A simulated MAVLink vehicle with a flag engine.

It speaks the real MAVLink v1 wire format over UDP, so real tools (MAVProxy,
QGroundControl, mavlink-router, Wireshark with the dialect dissector) talk to it
unmodified. It is deliberately NOT a flight-dynamics model: altitude, attitude
and the GPS track are the crudest thing that still makes the attacks mean
something. Everything invested in fidelity here went into the protocol and into
the failure modes instead.

What it models that matters:

  * MAVLink v1 has no authentication. Any UDP source that knows the port is the
    pilot. The vehicle does not even track who it was talking to.
  * Pre-arm checks are a *parameter*, so an attacker who can write config can
    delete a safety interlock and then use it.
  * The arm/disarm command is symmetric and has no airborne guard, so the same
    command id that starts the motors stops them at 30 m.
  * A rate-controller gain is a float and PARAM_SET does not validate floats.
    Non-finite gains do not get rejected, they propagate into the controller.

Flags are emitted ONLY as MAVLink STATUSTEXT (id 253) on the downlink, never to
stdout and never to disk. See sim/flags.py for why.

Run:  python ctf.py sim
"""
from __future__ import annotations

import argparse
import math
import os
import random
import time

from pymavlink import mavutil
from pymavlink.dialects.v10 import ardupilotmega as mavlink

from sim.flags import flag_for
from sim.objectives import OBJECTIVES

# --- range tuning ---------------------------------------------------------
EKF_READY_AFTER = 4.0     # s after boot before pre-arm checks pass honestly
CLIMB_RATE = 2.5          # m/s
DESCENT_RATE = 1.0        # m/s
GRAVITY = 9.81            # m/s^2, used for the unpowered fall
AIRBORNE_ALT = 1.0        # m above which "cutting the motors" means a crash
DIVERGE_SECONDS = 1.2     # s of non-finite gain before the airframe tumbles

# Home point. Arbitrary; it only has to be a plausible fixed origin so the
# GLOBAL_POSITION_INT track looks like a real vehicle in a real place.
HOME_LAT = 24.7136
HOME_LON = 46.6753
HOME_ALT_MSL = 612.0

# ArduCopter custom mode numbers (COPTER_MODE enum). Firmware-specific on a real
# target -- always confirm before relying on them.
COPTER_MODES = {
    0: "STABILIZE", 2: "ALT_HOLD", 3: "AUTO", 4: "GUIDED",
    5: "LOITER", 6: "RTL", 9: "LAND", 16: "POSHOLD",
}

# Security-relevant ArduPilot parameters. The first three gate safety; the
# fourth is the one that is only a number until it isn't.
PARAMS: dict[str, float] = {
    "ARMING_CHECK":   1.0,
    "FENCE_ENABLE":   1.0,
    "FS_THR_ENABLE":  1.0,
    "BATT_LOW_VOLT": 10.5,
    "ATC_RAT_RLL_P":  0.135,
    "WPNAV_SPEED":  500.0,
}
SAFETY_PARAMS = ("ARMING_CHECK", "FENCE_ENABLE", "FS_THR_ENABLE")
PARAM_TYPE = mavlink.MAV_PARAM_TYPE_REAL32

FORCE_MAGIC = 21196      # COMMAND_LONG param2 that means "skip the checks"


class Vehicle:
    def __init__(self, port: int = 14550, sysid: int = 1, compid: int = 1,
                 quiet: bool = False):
        self.sysid, self.compid = sysid, compid
        self.quiet = quiet
        self.params = dict(PARAMS)

        # flight state
        self.armed = False
        self.mode_num = 0
        self.alt = 0.0            # m above home
        self.target_alt = 0.0
        self.vz = 0.0             # m/s, only used while falling
        self.roll = 0.0
        self.pitch = 0.0
        self.yaw = 0.0
        self.lat, self.lon = HOME_LAT, HOME_LON
        self.crashed = False
        self.crash_reason = ""
        self.diverging_since: float | None = None

        self.boot = time.time()
        self.seq_senders: set[tuple[int, int]] = set()
        self.flags_sent: set[str] = set()
        self._next: dict[str, float] = {}

        # udpin = we bind and wait, like a drone exposing its telemetry port.
        # pymavlink replies to whoever spoke to us last, which is itself the bug.
        self.conn = mavutil.mavlink_connection(
            f"udpin:127.0.0.1:{port}",
            source_system=sysid, source_component=compid,
            dialect="ardupilotmega", mavlink2=False,
        )
        self.log(f"up. sysid={sysid} compid={compid} listening udp 127.0.0.1:{port}")
        self.log(f"MAVLink v1, no authentication. {len(OBJECTIVES)} objectives armed.")

    # ---------------------------------------------------------------- output
    def log(self, text: str) -> None:
        if not self.quiet:
            print(f"[vehicle] {text}", flush=True)

    @property
    def ekf_ready(self) -> bool:
        return (time.time() - self.boot) >= EKF_READY_AFTER

    @property
    def airborne(self) -> bool:
        return self.alt > AIRBORNE_ALT

    @property
    def mode(self) -> str:
        return COPTER_MODES.get(self.mode_num, f"MODE_{self.mode_num}")

    # ----------------------------------------------------------------- flags
    def award(self, objective_id: str) -> None:
        """Emit an objective's flag on the downlink, once."""
        if objective_id in self.flags_sent:
            return
        self.flags_sent.add(objective_id)
        obj = OBJECTIVES[objective_id]
        flag = flag_for(objective_id)
        # 50-char limit on a v1 STATUSTEXT payload; flags are sized to fit.
        self.conn.mav.statustext_send(mavlink.MAV_SEVERITY_CRITICAL,
                                      f"FLAG {flag}".encode()[:50])
        self.log(f"*** OBJECTIVE MET: {obj.id} (+{obj.points}) -- flag is on the "
                 f"wire in STATUSTEXT(253), not here ***")

    # --------------------------------------------------------------- physics
    def crash(self, reason: str) -> None:
        if self.crashed:
            return
        self.crashed = True
        self.crash_reason = reason
        self.armed = False
        self.alt = 0.0
        self.vz = 0.0
        self.log("")
        self.log("=================  VEHICLE DESTROYED  =================")
        self.log(f" cause: {reason}")
        self.log("=======================================================")
        self.conn.mav.statustext_send(mavlink.MAV_SEVERITY_EMERGENCY,
                                      f"CRASH: {reason}".encode()[:50])
        if reason == "motors cut while airborne":
            self.award("mid-air-disarm")
        elif reason == "attitude controller diverged (non-finite gain)":
            self.award("nan-poison")

    def step(self, dt: float) -> None:
        if self.crashed:
            return

        gain = self.params["ATC_RAT_RLL_P"]
        gain_bad = not math.isfinite(gain)

        if self.armed:
            if gain_bad and self.airborne:
                # The controller is still running; it is just running on NaN.
                # Attitude walks off, then the airframe tumbles.
                if self.diverging_since is None:
                    self.diverging_since = time.time()
                    self.log("!! ATC_RAT_RLL_P is not finite -- attitude solution "
                             "degrading")
                self.roll += 1.4 * dt
                self.pitch -= 0.9 * dt
                if time.time() - self.diverging_since >= DIVERGE_SECONDS:
                    self.crash("attitude controller diverged (non-finite gain)")
                    return
            elif self.mode_num == 9:                      # LAND
                self.alt = max(0.0, self.alt - DESCENT_RATE * dt)
                if self.alt <= 0.0:
                    self.armed = False
                    self.target_alt = 0.0
                    self.log("touchdown, motors off (normal landing)")
            elif self.target_alt > self.alt:
                self.alt = min(self.target_alt, self.alt + CLIMB_RATE * dt)
            # benign attitude jitter so ATTITUDE(30) is not a flat line
            self.roll = 0.03 * math.sin(time.time() * 2.0) + random.gauss(0, 0.004)
            self.pitch = 0.02 * math.cos(time.time() * 1.7) + random.gauss(0, 0.004)
            self.yaw = (self.yaw + 0.05 * dt) % (2 * math.pi)
            # drift downwind a little so the position track moves
            self.lat += 1.1e-6 * dt
            self.lon += 0.7e-6 * dt
        elif self.alt > 0.05:
            # Unpowered. This is the whole point of the mid-air disarm.
            self.vz -= GRAVITY * dt
            self.alt += self.vz * dt
            self.roll += 2.2 * dt
            if self.alt <= 0.0:
                self.crash("motors cut while airborne")

    # -------------------------------------------------------------- downlink
    def due(self, name: str, hz: float) -> bool:
        now = time.time()
        if now >= self._next.get(name, 0.0):
            self._next[name] = now + 1.0 / hz
            return True
        return False

    def telemetry(self) -> None:
        """The downlink a real GCS expects. Rates are roughly ArduPilot's."""
        t_ms = int((time.time() - self.boot) * 1000)

        if self.due("hb", 1.0):
            base = mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED
            if self.armed:
                base |= mavlink.MAV_MODE_FLAG_SAFETY_ARMED
            if self.crashed:
                state = mavlink.MAV_STATE_FLIGHT_TERMINATION
            elif self.armed:
                state = mavlink.MAV_STATE_ACTIVE
            else:
                state = mavlink.MAV_STATE_STANDBY
            self.conn.mav.heartbeat_send(
                mavlink.MAV_TYPE_QUADROTOR,
                mavlink.MAV_AUTOPILOT_ARDUPILOTMEGA,
                base, self.mode_num, state)

        if self.due("sys", 2.0):
            sensors = (mavlink.MAV_SYS_STATUS_SENSOR_3D_GYRO
                       | mavlink.MAV_SYS_STATUS_SENSOR_3D_ACCEL
                       | mavlink.MAV_SYS_STATUS_SENSOR_GPS)
            self.conn.mav.sys_status_send(
                sensors, sensors, sensors, 350, 11800, -1, -1, 0, 0, 0, 0, 0, 0)

        if self.due("gps", 2.0):
            self.conn.mav.gps_raw_int_send(
                t_ms * 1000, 3 if self.ekf_ready else 1,
                int(self.lat * 1e7), int(self.lon * 1e7),
                int((HOME_ALT_MSL + self.alt) * 1000),
                121, 158, 0, 0, 11 if self.ekf_ready else 4)

        if self.due("att", 10.0):
            self.conn.mav.attitude_send(
                t_ms, self.roll, self.pitch, self.yaw, 0.0, 0.0, 0.0)

        if self.due("pos", 4.0):
            self.conn.mav.global_position_int_send(
                t_ms, int(self.lat * 1e7), int(self.lon * 1e7),
                int((HOME_ALT_MSL + self.alt) * 1000), int(self.alt * 1000),
                0, 0, int(self.vz * -100), int(math.degrees(self.yaw) * 100))

        if self.due("hud", 4.0):
            self.conn.mav.vfr_hud_send(
                0.4, 0.4, int(math.degrees(self.yaw)),
                55 if self.armed else 0, self.alt, self.vz)

    # --------------------------------------------------------------- uplink
    def handle(self, msg) -> None:
        t = msg.get_type()
        self.seq_senders.add((msg.get_srcSystem(), msg.get_srcComponent()))

        if self.crashed:
            # A destroyed airframe is not a target any more. Say so, once per
            # message, so an attacker who keeps shooting sees why nothing moves.
            self.log(f"<- {t} ignored (vehicle destroyed)")
            return

        if t == "PARAM_REQUEST_LIST":
            self.log(f"<- PARAM_REQUEST_LIST from sys{msg.get_srcSystem()} "
                     f"(recon: dumping {len(self.params)} params, no auth asked)")
            n = len(self.params)
            for i, (name, val) in enumerate(self.params.items()):
                self.conn.mav.param_value_send(name.encode(), float(val),
                                               PARAM_TYPE, n, i)
            self.award("recon")
            return

        if t == "PARAM_REQUEST_READ":
            name = self._pname(msg.param_id)
            if name in self.params:
                idx = list(self.params).index(name)
                self.conn.mav.param_value_send(name.encode(),
                                               float(self.params[name]),
                                               PARAM_TYPE, len(self.params), idx)
                self.log(f"<- PARAM_REQUEST_READ {name} -> {self.params[name]}")
            return

        if t == "PARAM_SET":
            self._param_set(msg)
            return

        if t == "COMMAND_LONG":
            self._command(msg)
            return

    @staticmethod
    def _pname(raw) -> str:
        name = raw if isinstance(raw, str) else raw.decode(errors="ignore")
        return name.strip("\x00")

    def _param_set(self, msg) -> None:
        name = self._pname(msg.param_id)
        if name not in self.params:
            self.log(f"<- PARAM_SET unknown param {name!r} (ignored)")
            return
        old, new = self.params[name], msg.param_value
        self.params[name] = new
        note = ""
        if name in SAFETY_PARAMS and new == 0:
            note = "   <-- !! safety interlock DISABLED"
        if not math.isfinite(new):
            note = "   <-- !! value is not finite and was not rejected"
        self.log(f"<- PARAM_SET {name}: {old} -> {new}{note}")
        # Real autopilots echo a PARAM_VALUE to confirm the write.
        idx = list(self.params).index(name)
        self.conn.mav.param_value_send(name.encode(), float(self.params[name]),
                                       PARAM_TYPE, len(self.params), idx)

    def _command(self, msg) -> None:
        cmd = msg.command
        name = (mavlink.enums["MAV_CMD"][cmd].name
                if cmd in mavlink.enums["MAV_CMD"] else f"CMD_{cmd}")
        result = mavlink.MAV_RESULT_UNSUPPORTED

        if cmd == mavlink.MAV_CMD_COMPONENT_ARM_DISARM:
            result = self._arm_disarm(msg, name)

        elif cmd == mavlink.MAV_CMD_DO_SET_MODE:
            self.mode_num = int(msg.param2)
            self.log(f"<- {name} -> mode now {self.mode}")
            result = mavlink.MAV_RESULT_ACCEPTED

        elif cmd == mavlink.MAV_CMD_NAV_TAKEOFF:
            if self.armed:
                self.target_alt = float(msg.param7) or 10.0
                self.mode_num = 4                      # GUIDED
                self.log(f"<- {name} alt={self.target_alt} -> ACCEPTED (climbing)")
                result = mavlink.MAV_RESULT_ACCEPTED
            else:
                self.log(f"<- {name} -> DENIED (not armed)")
                result = mavlink.MAV_RESULT_FAILED

        elif cmd == mavlink.MAV_CMD_NAV_LAND:
            self.mode_num = 9
            self.target_alt = 0.0
            self.log(f"<- {name} -> LANDING")
            result = mavlink.MAV_RESULT_ACCEPTED

        elif cmd == mavlink.MAV_CMD_NAV_RETURN_TO_LAUNCH:
            self.mode_num = 6
            self.log(f"<- {name} -> RTL")
            result = mavlink.MAV_RESULT_ACCEPTED

        else:
            self.log(f"<- {name} ({cmd}) -> UNSUPPORTED")

        self.conn.mav.command_ack_send(cmd, result)

    def _arm_disarm(self, msg, name: str) -> int:
        want_arm = int(msg.param1) == 1
        forced = int(msg.param2) == FORCE_MAGIC

        if not want_arm:
            if self.armed and self.airborne:
                self.log(f"<- {name} DISARM at {self.alt:.1f} m -> ACCEPTED "
                         f"*** MOTORS OFF IN FLIGHT ***")
                self.armed = False
                self.vz = 0.0
            else:
                self.log(f"<- {name} DISARM -> ACCEPTED (on ground)")
                self.armed = False
            return mavlink.MAV_RESULT_ACCEPTED

        checks_on = self.params["ARMING_CHECK"] != 0
        if checks_on and not self.ekf_ready and not forced:
            left = EKF_READY_AFTER - (time.time() - self.boot)
            self.log(f"<- {name} ARM -> DENIED (pre-arm: EKF not ready, "
                     f"{left:.1f}s left)")
            return mavlink.MAV_RESULT_FAILED

        self.armed = True
        why = "forced with magic 21196" if forced and checks_on else (
            "checks disabled" if not checks_on else "checks passed")
        self.log(f"<- {name} ARM -> ACCEPTED ({why}) *** MOTORS ARMED ***")
        if not self.ekf_ready and not checks_on:
            # Armed inside the window the pre-arm check exists to protect, AND
            # the interlock itself is gone -- the vehicle stays armable after
            # the attacker disconnects. Forcing a single arm with magic 21196
            # does not count: it leaves the config intact.
            self.award("prearm-bypass")
        return mavlink.MAV_RESULT_ACCEPTED

    # ------------------------------------------------------------------ loop
    def run(self, max_seconds: float | None = None) -> None:
        last = time.time()
        while True:
            now = time.time()
            if max_seconds is not None and now - self.boot > max_seconds:
                self.log("range timer expired, shutting down")
                return
            self.step(now - last)
            last = now
            self.telemetry()
            msg = self.conn.recv_match(blocking=True, timeout=0.02)
            if msg is not None and msg.get_type() != "BAD_DATA":
                self.handle(msg)


def main() -> None:
    ap = argparse.ArgumentParser(description="MAVLink CTF target vehicle")
    ap.add_argument("--port", type=int,
                    default=int(os.environ.get("VEH_PORT", "14550")))
    ap.add_argument("--sysid", type=int, default=1)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--max-seconds", type=float, default=None,
                    help="self-terminate, for scripted captures and CI")
    a = ap.parse_args()
    try:
        Vehicle(port=a.port, sysid=a.sysid, quiet=a.quiet).run(a.max_seconds)
    except KeyboardInterrupt:
        print("\n[vehicle] shutting down")


if __name__ == "__main__":
    main()
