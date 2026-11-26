#!/usr/bin/env python3
"""
_harness.py -- the thin GCS-side link every attack script shares.

This exists so an attack module is nothing but its idea. No socket setup, no
ack bookkeeping, no telemetry parsing: one `Link`, and the handful of verbs the
protocol actually gives an attacker.

The link identifies itself as sysid 255 / compid 190, which is the conventional
"ground control station" address. That is the honest default for this lab: it
makes the attacker a SECOND GCS on the link rather than a spoof of the first
one, which is exactly what detect/rules.py R5 looks for. If you want to see
what impersonation does to that detection, construct the link with
sysid=<the real GCS id> and watch R5 go quiet while the attack still lands.
"""
from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

from pymavlink import mavutil
from pymavlink.dialects.v10 import ardupilotmega as mavlink

from sim.flags import extract_flag

GCS_SYSID = 255
GCS_COMPID = 190


@dataclass
class Link:
    host: str = "127.0.0.1"
    port: int = 14550
    sysid: int = GCS_SYSID
    compid: int = GCS_COMPID
    verbose: bool = True
    # A real GCS heartbeats at 1 Hz for the whole session. Offensive tooling
    # usually does not bother, which is a detection all by itself (R5). Leave
    # this False to look like a tool; set it True to look like a pilot.
    heartbeat: bool = False

    flags: dict[str, str] = field(default_factory=dict)
    statustexts: list[str] = field(default_factory=list)
    alt: float = 0.0
    armed: bool = False
    mode: int = 0
    params: dict[str, float] = field(default_factory=dict)
    target_system: int = 1
    target_component: int = 1

    def __post_init__(self) -> None:
        self._next_hb = 0.0
        self.conn = mavutil.mavlink_connection(
            f"udpout:{self.host}:{self.port}",
            source_system=self.sysid, source_component=self.compid,
            dialect="ardupilotmega", mavlink2=False,
        )

    # ------------------------------------------------------------------ util
    def log(self, text: str) -> None:
        if self.verbose:
            print(f"[attacker] {text}", flush=True)

    def close(self) -> None:
        try:
            self.conn.close()
        except Exception:
            pass

    # ------------------------------------------------------------- receiving
    def _absorb(self, msg) -> None:
        """Every received message passes through here. Telemetry is free intel."""
        t = msg.get_type()
        if t == "HEARTBEAT":
            self.target_system = msg.get_srcSystem()
            self.target_component = msg.get_srcComponent()
            self.armed = bool(msg.base_mode
                              & mavlink.MAV_MODE_FLAG_SAFETY_ARMED)
            self.mode = msg.custom_mode
        elif t == "GLOBAL_POSITION_INT":
            self.alt = msg.relative_alt / 1000.0
        elif t == "PARAM_VALUE":
            name = (msg.param_id if isinstance(msg.param_id, str)
                    else msg.param_id.decode(errors="ignore")).strip("\x00")
            self.params[name] = msg.param_value
        elif t == "STATUSTEXT":
            text = (msg.text if isinstance(msg.text, str)
                    else msg.text.decode(errors="ignore")).strip("\x00")
            self.statustexts.append(text)
            flag = extract_flag(text)
            if flag:
                objective = flag.split("{")[1].rsplit("_", 1)[0]
                if objective not in self.flags:
                    self.flags[objective] = flag
                    self.log(f"*** FLAG CAPTURED off the downlink: {flag}")
            else:
                self.log(f"vehicle says: {text}")

    def _keepalive(self) -> None:
        if not self.heartbeat or time.time() < self._next_hb:
            return
        self._next_hb = time.time() + 1.0
        self.conn.mav.heartbeat_send(mavlink.MAV_TYPE_GCS,
                                     mavlink.MAV_AUTOPILOT_INVALID, 0, 0,
                                     mavlink.MAV_STATE_ACTIVE)

    def recv(self, types: tuple[str, ...] | None = None, timeout: float = 2.0):
        """Pump the link until a message of `types` arrives, or time runs out."""
        deadline = time.time() + timeout
        while time.time() < deadline:
            self._keepalive()
            msg = self.conn.recv_match(blocking=True,
                                       timeout=max(0.01, deadline - time.time()))
            if msg is None or msg.get_type() == "BAD_DATA":
                continue
            self._absorb(msg)
            if types is None or msg.get_type() in types:
                return msg
        return None

    def pump(self, seconds: float, until=None) -> None:
        """Just listen. `until(link) -> bool` breaks early."""
        deadline = time.time() + seconds
        while time.time() < deadline:
            self.recv(timeout=min(0.2, max(0.01, deadline - time.time())))
            if until is not None and until(self):
                return

    def wait_heartbeat(self, timeout: float = 10.0):
        """A vehicle that is up tells you what it is, unprompted, forever."""
        # udpout means the vehicle does not know we exist until we speak first,
        # so announce ourselves repeatedly until it answers. The repeat matters
        # when the vehicle is still booting: a single lost hello would otherwise
        # leave both ends waiting for the other.
        deadline = time.time() + timeout
        hb = None
        while hb is None and time.time() < deadline:
            self.conn.mav.heartbeat_send(mavlink.MAV_TYPE_GCS,
                                         mavlink.MAV_AUTOPILOT_INVALID, 0, 0,
                                         mavlink.MAV_STATE_ACTIVE)
            hb = self.recv(("HEARTBEAT",), timeout=0.5)
        if hb is None:
            raise TimeoutError(f"no heartbeat from {self.host}:{self.port} "
                               f"in {timeout}s -- is the vehicle running?")
        self.log(f"heartbeat: sysid={hb.get_srcSystem()} "
                 f"type={mavlink.enums['MAV_TYPE'][hb.type].name} "
                 f"autopilot={mavlink.enums['MAV_AUTOPILOT'][hb.autopilot].name}")
        return hb

    # -------------------------------------------------------------- sending
    def command(self, cmd: int, *params: float, wait: bool = True,
                timeout: float = 2.0):
        """COMMAND_LONG (76). Returns the MAV_RESULT from the ACK (77), or None."""
        p = list(params) + [0.0] * (7 - len(params))
        self.conn.mav.command_long_send(self.target_system, self.target_component,
                                        cmd, 0, *p[:7])
        if not wait:
            return None
        ack = self.recv(("COMMAND_ACK",), timeout=timeout)
        while ack is not None and ack.command != cmd:
            ack = self.recv(("COMMAND_ACK",), timeout=timeout)
        if ack is None:
            return None
        return ack.result

    def param_set(self, name: str, value: float, timeout: float = 2.0):
        """PARAM_SET (23). Returns the echoed value, which is your write oracle."""
        self.conn.mav.param_set_send(self.target_system, self.target_component,
                                     name.encode(), float(value),
                                     mavlink.MAV_PARAM_TYPE_REAL32)
        echo = self.recv(("PARAM_VALUE",), timeout=timeout)
        deadline = time.time() + timeout
        while echo is not None and time.time() < deadline:
            got = (echo.param_id if isinstance(echo.param_id, str)
                   else echo.param_id.decode(errors="ignore")).strip("\x00")
            if got == name:
                return echo.param_value
            echo = self.recv(("PARAM_VALUE",), timeout=0.5)
        return None

    def param_list(self, timeout: float = 3.0) -> dict[str, float]:
        """PARAM_REQUEST_LIST (21) -> the whole config, unauthenticated."""
        self.conn.mav.param_request_list_send(self.target_system,
                                              self.target_component)
        self.pump(timeout)
        return dict(self.params)

    # ------------------------------------------------------------- shortcuts
    def arm(self, force: bool = False):
        return self.command(mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 1,
                            21196 if force else 0)

    def disarm(self, force: bool = False):
        return self.command(mavlink.MAV_CMD_COMPONENT_ARM_DISARM, 0,
                            21196 if force else 0)

    def takeoff(self, alt: float):
        return self.command(mavlink.MAV_CMD_NAV_TAKEOFF,
                            0, 0, 0, 0, 0, 0, alt)

    def land(self):
        return self.command(mavlink.MAV_CMD_NAV_LAND)

    def set_mode(self, mode_num: int):
        return self.command(mavlink.MAV_CMD_DO_SET_MODE,
                            mavlink.MAV_MODE_FLAG_CUSTOM_MODE_ENABLED, mode_num)


def result_name(result) -> str:
    if result is None:
        return "NO ACK"
    return mavlink.enums["MAV_RESULT"][result].name


def nan() -> float:
    return float("nan")


def isfinite(x: float) -> bool:
    return math.isfinite(x)
