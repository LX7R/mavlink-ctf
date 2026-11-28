#!/usr/bin/env python3
"""
vehicle.py -- the target. A simulated MAVLink aircraft with a flag engine.

It speaks the real MAVLink v1 wire format over UDP, so real tools (MAVProxy,
QGroundControl, mavlink-router, Wireshark with a dialect dissector) talk to it
unmodified. It is deliberately NOT a flight-dynamics model: altitude, attitude
and the GPS track are the crudest thing that still makes the attacks mean
something. Everything invested in fidelity went into the protocol and the
failure modes instead.

Two links, which is how a real aircraft is wired and which the range depends on:

  * the COMMAND link (udp 14550). Anyone who sends to it is the pilot, because
    MAVLink v1 has no authentication. This is where the attacks arrive.
  * the TELEMETRY DOWNLINK to the ground station (udp 14551 by default). The
    aircraft transmits to it continuously, in the clear, whether or not anybody
    is there. You are not the ground station, which is exactly why objective 1
    is to go and read it anyway.

What it models that matters:

  * no authentication, so the arm command and the reboot command are available
    to whoever can reach the port;
  * pre-arm checks are a *parameter*, so config write access is safety write
    access;
  * arm/disarm is symmetric with no airborne guard, so the command that starts
    the motors stops them at 30 m;
  * PREFLIGHT_REBOOT_SHUTDOWN is accepted in flight, because the firmware has
    no way to know the aircraft is not on a bench;
  * a rate-controller gain is a float and PARAM_SET does not validate floats,
    so non-finite values propagate into the controller instead of being
    rejected.

Flags leave the aircraft ONLY as MAVLink STATUSTEXT (id 253), never to stdout
and never to disk. See sim/flags.py.

Run:  python ctf.py sim
"""
from __future__ import annotations

import argparse
import math
import os
import random
import socket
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
AIRBORNE_ALT = 1.0        # m above which losing the motors means a crash
DIVERGE_SECONDS = 1.2     # s of non-finite gain before the airframe tumbles
BEACON_SECONDS = 8.0      # how often the downlink carries the eavesdrop flag

# Home point. Arbitrary: it only has to be a plausible fixed origin so the
# position track looks like a real aircraft in a real place.
HOME_LAT = 24.7136
HOME_LON = 46.6753
HOME_ALT_MSL = 612.0

# ArduCopter custom mode numbers (COPTER_MODE enum). Firmware-specific on a
# real target: always confirm before relying on them.
COPTER_MODES = {
    0: "STABILIZE", 2: "ALT_HOLD", 3: "AUTO", 4: "GUIDED",
    5: "LOITER", 6: "RTL", 9: "LAND", 16: "POSHOLD",
}

# Security-relevant ArduPilot parameters. The first three gate safety; the
# fourth is the one that is only a number until it isn't.
DEFAULT_PARAMS: dict[str, float] = {
    "ARMING_CHECK":   1.0,
    "FENCE_ENABLE":   1.0,
    "FS_THR_ENABLE":  1.0,
    "BATT_LOW_VOLT": 10.5,
    "ATC_RAT_RLL_P":  0.135,
    "WPNAV_SPEED":  500.0,
}
SAFETY_PARAMS = ("ARMING_CHECK", "FENCE_ENABLE", "FS_THR_ENABLE")
PARAM_TYPE = mavlink.MAV_PARAM_TYPE_REAL32

FORCE_MAGIC = 21196       # COMMAND_LONG param2 meaning "skip the checks"
CMD_REBOOT = 246          # MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN

# Which crash cause earns which objective.
CRASH_MOTORS = "motors cut while airborne"
CRASH_REBOOT = "flight controller rebooted in flight"
CRASH_GAIN = "attitude controller diverged (non-finite gain)"
CRASH_AWARDS = {
    CRASH_MOTORS: "mid-air-disarm",
    CRASH_REBOOT: "reboot-in-flight",
    CRASH_GAIN: "nan-poison",
}


class GroundStationLink:
    """A one-way UDP transmitter to the configured ground station.

    The aircraft talks into this whether or not anything is listening, because
    that is what a telemetry downlink is. An unconnected UDP socket makes an
    absent ground station a non-event, which is the behaviour we want: the
    stream has to be on the wire for objective 1 to be solvable by capture.
    """

    def __init__(self, host: str, port: int):
        self.addr = (host, port)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)

    def write(self, buf) -> None:
        try:
            self.sock.sendto(bytes(buf), self.addr)
        except OSError:
            pass


class Vehicle:
    def __init__(self, port: int = 14550, sysid: int = 1, compid: int = 1,
                 gcs: tuple[str, int] = ("127.0.0.1", 14551),
                 quiet: bool = False):
        self.sysid, self.compid = sysid, compid
        self.quiet = quiet
        self.params = dict(DEFAULT_PARAMS)

        self.armed = False
        self.mode_num = 0
        self.alt = 0.0
        self.target_alt = 0.0
        self.vz = 0.0
        self.roll = self.pitch = self.yaw = 0.0
        self.lat, self.lon = HOME_LAT, HOME_LON
        self.crashed = False
        self.crash_reason = ""
        self.pending_reason = ""      # why it is falling, decided before impact
        self.diverging_since: float | None = None
        self.reboots = 0

        self.boot = time.time()
        self.flags_sent: set[str] = set()
        self._next: dict[str, float] = {}

        # The command link. udpin = we bind and wait, like an aircraft exposing
        # its telemetry port. pymavlink answers whoever spoke last, which is
        # itself the bug being taught.
        self.conn = mavutil.mavlink_connection(
            f"udpin:127.0.0.1:{port}",
            source_system=sysid, source_component=compid,
            dialect="ardupilotmega", mavlink2=False,
        )
        # The telemetry downlink. Its own MAVLink object so its sequence
        # numbers are a consistent stream, the way a real downlink looks.
        self.gcs_addr = gcs
        self.gcs = mavlink.MAVLink(GroundStationLink(*gcs),
                                   srcSystem=sysid, srcComponent=compid)

        self.log(f"up. sysid={sysid} compid={compid}")
        self.log(f"command link   udp 127.0.0.1:{port}  (unauthenticated)")
        self.log(f"telemetry down udp {gcs[0]}:{gcs[1]}  (unencrypted, "
                 f"transmitting whether or not anyone is listening)")
        self.log(f"{len(OBJECTIVES)} objectives armed.")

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

    # ----------------------------------------------------------------- links
    def send(self, kind: str, *args) -> None:
        """Downlink a message on BOTH links, the way a real aircraft does."""
        for link in (self.conn.mav, self.gcs):
            try:
                getattr(link, f"{kind}_send")(*args)
            except Exception:
                # A dead link must not take the aircraft down with it.
                pass

    # ----------------------------------------------------------------- flags
    def award(self, objective_id: str) -> None:
        """Emit an objective's flag, once, on the downlink and nowhere else."""
        if objective_id in self.flags_sent:
            return
        self.flags_sent.add(objective_id)
        obj = OBJECTIVES[objective_id]
        text = f"FLAG {flag_for(objective_id)}".encode()[:50]
        self.send("statustext", mavlink.MAV_SEVERITY_CRITICAL, text)
        self.log(f"*** OBJECTIVE MET: {obj.id} (+{obj.points}) -- the flag is "
                 f"on the wire in STATUSTEXT(253), not here ***")

    def beacon(self) -> None:
        """The eavesdrop flag, down the telemetry link only.

        Deliberately NOT sent on the command link: an attacker who merely talks
        to the aircraft must not be handed it. You have to capture the downlink
        the aircraft is already transmitting, which is the objective.
        """
        self.gcs.statustext_send(
            mavlink.MAV_SEVERITY_INFO,
            f"FLAG {flag_for('eavesdrop')}".encode()[:50])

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
        self.send("statustext", mavlink.MAV_SEVERITY_EMERGENCY,
                  f"CRASH: {reason}".encode()[:50])
        objective = CRASH_AWARDS.get(reason)
        if objective:
            self.award(objective)

    def reboot(self) -> None:
        """Restart the flight controller.

        On the ground this is a nuisance: state resets, parameters reload from
        storage, the EKF has to settle again. In the air it is a total loss of
        control, and the fall is what kills it, not the reboot.
        """
        self.reboots += 1
        if self.airborne:
            self.log(f"!! REBOOT COMMANDED AT {self.alt:.1f} m -- flight "
                     f"controller going down, aircraft is now a brick")
            self.armed = False
            self.vz = 0.0
            self.pending_reason = CRASH_REBOOT
            return
        self.log("!! REBOOT COMMANDED on the ground -- restarting")
        self.log("   (state cleared, parameters reloaded, EKF settling again. "
                 "On the ground this costs the operator a minute. Try it when "
                 "the aircraft has somewhere to fall from.)")
        self.params = dict(DEFAULT_PARAMS)
        self.armed = False
        self.mode_num = 0
        self.alt = self.target_alt = self.vz = 0.0
        self.diverging_since = None
        self.boot = time.time()
        self.send("statustext", mavlink.MAV_SEVERITY_WARNING,
                  b"PREFLIGHT_REBOOT_SHUTDOWN: rebooting")

    def step(self, dt: float) -> None:
        if self.crashed:
            return

        gain_bad = not math.isfinite(self.params["ATC_RAT_RLL_P"])

        if self.armed:
            if gain_bad and self.airborne:
                # The controller is still running. It is just running on NaN.
                if self.diverging_since is None:
                    self.diverging_since = time.time()
                    self.log("!! ATC_RAT_RLL_P is not finite -- attitude "
                             "solution degrading")
                self.roll += 1.4 * dt
                self.pitch -= 0.9 * dt
                if time.time() - self.diverging_since >= DIVERGE_SECONDS:
                    self.crash(CRASH_GAIN)
                    return
            elif self.mode_num == 9:                      # LAND
                self.alt = max(0.0, self.alt - DESCENT_RATE * dt)
                if self.alt <= 0.0:
                    self.armed = False
                    self.target_alt = 0.0
                    self.log("touchdown, motors off (normal landing)")
            elif self.target_alt > self.alt:
                self.alt = min(self.target_alt, self.alt + CLIMB_RATE * dt)
            self.roll = 0.03 * math.sin(time.time() * 2.0) + random.gauss(0, 0.004)
            self.pitch = 0.02 * math.cos(time.time() * 1.7) + random.gauss(0, 0.004)
            self.yaw = (self.yaw + 0.05 * dt) % (2 * math.pi)
            self.lat += 1.1e-6 * dt
            self.lon += 0.7e-6 * dt
        elif self.alt > 0.05:
            # Unpowered, whatever took the power away.
            self.vz -= GRAVITY * dt
            self.alt += self.vz * dt
            self.roll += 2.2 * dt
            if self.alt <= 0.0:
                self.crash(self.pending_reason or CRASH_MOTORS)

    # -------------------------------------------------------------- downlink
    def due(self, name: str, hz: float) -> bool:
        now = time.time()
        if now >= self._next.get(name, 0.0):
            self._next[name] = now + 1.0 / hz
            return True
        return False

    def telemetry(self) -> None:
        """The downlink a real ground station expects. Rates are ArduPilot-ish."""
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
            self.send("heartbeat", mavlink.MAV_TYPE_QUADROTOR,
                      mavlink.MAV_AUTOPILOT_ARDUPILOTMEGA, base,
                      self.mode_num, state)

        if self.due("sys", 2.0):
            sensors = (mavlink.MAV_SYS_STATUS_SENSOR_3D_GYRO
                       | mavlink.MAV_SYS_STATUS_SENSOR_3D_ACCEL
                       | mavlink.MAV_SYS_STATUS_SENSOR_GPS)
            self.send("sys_status", sensors, sensors, sensors, 350, 11800,
                      -1, -1, 0, 0, 0, 0, 0, 0)

        if self.due("gps", 2.0):
            self.send("gps_raw_int", t_ms * 1000, 3 if self.ekf_ready else 1,
                      int(self.lat * 1e7), int(self.lon * 1e7),
                      int((HOME_ALT_MSL + self.alt) * 1000), 121, 158, 0, 0,
                      11 if self.ekf_ready else 4)

        if self.due("att", 10.0):
            self.send("attitude", t_ms, self.roll, self.pitch, self.yaw,
                      0.0, 0.0, 0.0)

        if self.due("pos", 4.0):
            self.send("global_position_int", t_ms, int(self.lat * 1e7),
                      int(self.lon * 1e7),
                      int((HOME_ALT_MSL + self.alt) * 1000),
                      int(self.alt * 1000), 0, 0, int(self.vz * -100),
                      int(math.degrees(self.yaw) * 100))

        if self.due("hud", 4.0):
            self.send("vfr_hud", 0.4, 0.4, int(math.degrees(self.yaw)),
                      55 if self.armed else 0, self.alt, self.vz)

        if self.due("beacon", 1.0 / BEACON_SECONDS):
            self.beacon()

    # ---------------------------------------------------------------- uplink
    def handle(self, msg) -> None:
        t = msg.get_type()
        if self.crashed:
            self.log(f"<- {t} ignored (vehicle destroyed)")
            return

        if t == "PARAM_REQUEST_LIST":
            self.log(f"<- PARAM_REQUEST_LIST from sys{msg.get_srcSystem()} "
                     f"(dumping {len(self.params)} params, no auth asked)")
            n = len(self.params)
            for i, (name, val) in enumerate(self.params.items()):
                self.send("param_value", name.encode(), float(val),
                          PARAM_TYPE, n, i)
            return

        if t == "PARAM_REQUEST_READ":
            name = self._pname(msg.param_id)
            if name in self.params:
                idx = list(self.params).index(name)
                self.send("param_value", name.encode(),
                          float(self.params[name]), PARAM_TYPE,
                          len(self.params), idx)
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
        idx = list(self.params).index(name)
        self.send("param_value", name.encode(), float(self.params[name]),
                  PARAM_TYPE, len(self.params), idx)

    def _command(self, msg) -> None:
        cmd = msg.command
        name = (mavlink.enums["MAV_CMD"][cmd].name
                if cmd in mavlink.enums["MAV_CMD"] else f"CMD_{cmd}")
        result = mavlink.MAV_RESULT_UNSUPPORTED
        reboot_after = False

        if cmd == mavlink.MAV_CMD_COMPONENT_ARM_DISARM:
            result = self._arm_disarm(msg, name)

        elif cmd == CMD_REBOOT:
            result, reboot_after = self._reboot_cmd(msg, name)

        elif cmd == mavlink.MAV_CMD_DO_SET_MODE:
            self.mode_num = int(msg.param2)
            self.log(f"<- {name} -> mode now {self.mode}")
            result = mavlink.MAV_RESULT_ACCEPTED

        elif cmd == mavlink.MAV_CMD_NAV_TAKEOFF:
            if self.armed:
                self.target_alt = float(msg.param7) or 10.0
                self.mode_num = 4                      # GUIDED
                self.log(f"<- {name} alt={self.target_alt} -> ACCEPTED "
                         f"(climbing)")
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

        self.send("command_ack", cmd, result)
        if reboot_after:
            # Real autopilots acknowledge and then go down.
            self.reboot()

    def _reboot_cmd(self, msg, name: str) -> tuple[int, bool]:
        """MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN. param1 selects what to restart.

        1 = reboot autopilot, 2 = shutdown autopilot, 3 = reboot into the
        bootloader. 0 means "do nothing to the autopilot", which is what an
        attacker who sent the right command id with a default parameter block
        will discover the hard way.
        """
        action = int(msg.param1)
        if action == 0:
            self.log(f"<- {name} param1=0 -> ACCEPTED, and ignored. "
                     f"param1 selects what to restart; 0 selects nothing.")
            return mavlink.MAV_RESULT_ACCEPTED, False
        if action in (1, 2, 3):
            what = {1: "reboot", 2: "shutdown",
                    3: "reboot to bootloader"}[action]
            self.log(f"<- {name} param1={action} ({what}) -> ACCEPTED "
                     f"*** NO CHECK THAT THE AIRCRAFT IS ON THE GROUND ***")
            return mavlink.MAV_RESULT_ACCEPTED, True
        self.log(f"<- {name} param1={action} -> DENIED (not a valid action)")
        return mavlink.MAV_RESULT_DENIED, False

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
        return mavlink.MAV_RESULT_ACCEPTED

    # ------------------------------------------------------------------ loop
    def run(self, max_seconds: float | None = None) -> None:
        last = time.time()
        started = last
        while True:
            now = time.time()
            if max_seconds is not None and now - started > max_seconds:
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
    ap.add_argument("--gcs-host", default="127.0.0.1")
    ap.add_argument("--gcs-port", type=int,
                    default=int(os.environ.get("GCS_PORT", "14551")))
    ap.add_argument("--sysid", type=int, default=1)
    ap.add_argument("--quiet", action="store_true")
    ap.add_argument("--max-seconds", type=float, default=None,
                    help="self-terminate, for scripted captures and CI")
    a = ap.parse_args()
    try:
        Vehicle(port=a.port, sysid=a.sysid, quiet=a.quiet,
                gcs=(a.gcs_host, a.gcs_port)).run(a.max_seconds)
    except KeyboardInterrupt:
        print("\n[vehicle] shutting down")


if __name__ == "__main__":
    main()
