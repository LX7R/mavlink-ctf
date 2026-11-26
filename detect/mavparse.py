#!/usr/bin/env python3
"""
mavparse.py -- turn a pcap back into MAVLink frames.

The detector works off captures, never off a live socket. That is the point:
a rule that can only run inside the attack harness is not a rule anybody can
deploy. Everything in detect/ sees exactly what a sensor spanning the link
would see, and nothing else -- no vehicle internals, no attacker intent, no
knowledge of which attack was run.

Frame direction is decided by the UDP port, not by the sysid in the frame,
because the sysid is attacker-controlled and the port is not.
"""
from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from pymavlink.dialects.v10 import ardupilotmega as mavlink

from capture.pcap import read_udp

WIRE_PORT = 14550


@dataclass
class Frame:
    ts: float
    up: bool                 # True = towards the vehicle (an uplink command)
    sysid: int
    compid: int
    msgid: int
    type: str
    msg: object

    @property
    def src(self) -> tuple[int, int]:
        return (self.sysid, self.compid)


def _param_name(raw) -> str:
    name = raw if isinstance(raw, str) else raw.decode(errors="ignore")
    return name.strip("\x00")


def frames(path: str | Path, wire_port: int = WIRE_PORT) -> list[Frame]:
    """Every decodable MAVLink frame in the capture, in capture order."""
    parsers: dict[bool, mavlink.MAVLink] = {}
    out: list[Frame] = []
    for ts, src_port, dst_port, payload in read_udp(path):
        up = dst_port == wire_port
        if up is False and src_port != wire_port:
            # Neither end is the telemetry port: not this conversation.
            continue
        parser = parsers.get(up)
        if parser is None:
            parser = mavlink.MAVLink(None)
            parser.robust_parsing = True
            parsers[up] = parser
        try:
            msgs = parser.parse_buffer(payload) or []
        except Exception:
            continue
        for msg in msgs:
            if msg.get_type() == "BAD_DATA":
                continue
            out.append(Frame(ts=ts, up=up, sysid=msg.get_srcSystem(),
                             compid=msg.get_srcComponent(),
                             msgid=msg.get_msgId(), type=msg.get_type(),
                             msg=msg))
    return out


def text_of(msg) -> str:
    raw = getattr(msg, "text", "")
    text = raw if isinstance(raw, str) else raw.decode(errors="ignore")
    return text.strip("\x00")


def param_of(msg) -> str:
    return _param_name(getattr(msg, "param_id", ""))
