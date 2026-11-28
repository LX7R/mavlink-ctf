#!/usr/bin/env python3
"""
record.py -- run an attack against a fresh vehicle and bottle the evidence.

One command produces the three artefacts that make a finding reviewable by
somebody who was not there:

  pcaps/<id>.pcap        every datagram both directions, openable in Wireshark
  pcaps/<id>.meta.json   what was run, when, with which seed, what came back
  the vehicle's own log   streamed to your terminal as it happens

The vehicle is started fresh for every recording and killed afterwards, so a
capture can never inherit state from the last run. That is not tidiness: the
pre-arm window in sim/vehicle.py is measured from boot, and a reused vehicle
would make prearm-bypass unsolvable and the recording unreproducible.

Topology while recording:

    attack (Link, ephemeral port) ---> 127.0.0.1:14550  [this proxy]
                                           |  records both directions
                                           v
                                      127.0.0.1:14560  [sim/vehicle.py]

The attack is unaware of the proxy and talks to 14550 exactly as it would to a
real vehicle. capture/pcap.py explains how the proxy hop is elided from the
written frames.

A note on the committed captures: they were recorded with the default seed
(CTF_SEED=public), so the flags are in them, in cleartext, in the STATUSTEXT
frames -- that is deliberate, because the defensive half of this repo needs real
traffic to test against. If you host this range for other people, re-record with
your own CTF_SEED.
"""
from __future__ import annotations

import importlib
import json
import os
import selectors
import socket
import subprocess
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from attacks._harness import Link
from capture.pcap import PcapWriter
from sim.flags import range_seed

REPO = Path(__file__).resolve().parent.parent
WIRE_PORT = 14550        # what the attack talks to, and what gets recorded
VEHICLE_PORT = 14560     # where the real vehicle hides during a recording
LOOPBACK = "127.0.0.1"
DRAIN_SECONDS = 2.0      # keep recording after the attack returns


def attack_modules() -> dict[str, object]:
    """Every attacks/*.py that declares a MANIFEST, keyed by manifest id."""
    found = {}
    for path in sorted((REPO / "attacks").glob("*.py")):
        if path.stem.startswith("_"):
            continue
        mod = importlib.import_module(f"attacks.{path.stem}")
        manifest = getattr(mod, "MANIFEST", None)
        if manifest is not None:
            found[manifest.id] = mod
    return found


class Proxy:
    """A recording MITM between the attack and the vehicle."""

    def __init__(self, writer: PcapWriter):
        self.writer = writer
        self.stop = threading.Event()
        self.client: tuple[str, int] | None = None
        self.to_vehicle = 0
        self.to_attacker = 0

        self.wire = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.wire.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.wire.bind((LOOPBACK, WIRE_PORT))
        self.veh = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.veh.bind((LOOPBACK, 0))

    def serve(self) -> None:
        sel = selectors.DefaultSelector()
        sel.register(self.wire, selectors.EVENT_READ, "wire")
        sel.register(self.veh, selectors.EVENT_READ, "veh")
        while not self.stop.is_set():
            for key, _ in sel.select(timeout=0.1):
                if key.data == "wire":
                    data, addr = self.wire.recvfrom(65535)
                    self.client = addr
                    self.writer.write_udp(addr[0], addr[1], LOOPBACK,
                                          WIRE_PORT, data, to_vehicle=True)
                    self.veh.sendto(data, (LOOPBACK, VEHICLE_PORT))
                    self.to_vehicle += 1
                else:
                    data, _ = self.veh.recvfrom(65535)
                    if self.client is None:
                        continue
                    self.writer.write_udp(LOOPBACK, WIRE_PORT, self.client[0],
                                          self.client[1], data,
                                          to_vehicle=False)
                    self.wire.sendto(data, self.client)
                    self.to_attacker += 1
        sel.close()
        self.wire.close()
        self.veh.close()


def record(attack_id: str, out_dir: Path | None = None,
           verbose: bool = True) -> dict:
    mods = attack_modules()
    if attack_id not in mods:
        raise SystemExit(f"unknown attack {attack_id!r}; have: "
                         f"{', '.join(sorted(mods))}")
    mod = mods[attack_id]
    manifest = mod.MANIFEST
    if manifest.todo:
        what = {"fix": "ships broken on purpose. Fix it, then set todo=False "
                       "in its MANIFEST",
                "write": "is an empty brief. Write run(), then set todo=False "
                         "in its MANIFEST"}.get(manifest.mode, "is unfinished")
        raise SystemExit(
            f"{attack_id} {what}.\n"
            f"  file: attacks/{Path(mod.__file__).name}\n"
            f"  try it first: python ctf.py attack {attack_id}")

    out_dir = out_dir or (REPO / "pcaps")
    pcap_path = out_dir / f"{attack_id}.pcap"
    meta_path = out_dir / f"{attack_id}.meta.json"

    print(f"[record] {attack_id}: {manifest.title}")
    print(f"[record] seed={range_seed()}  ->  {pcap_path}")

    env = dict(os.environ, VEH_PORT=str(VEHICLE_PORT))
    sim = subprocess.Popen(
        [sys.executable, "-m", "sim.vehicle", "--port", str(VEHICLE_PORT),
         "--max-seconds", "180"],
        cwd=REPO, env=env)

    writer = PcapWriter(pcap_path)
    proxy = Proxy(writer)
    proxy_thread = threading.Thread(target=proxy.serve, daemon=True)
    proxy_thread.start()

    link = Link(host=LOOPBACK, port=WIRE_PORT, verbose=verbose)
    started = time.time()
    error: str | None = None
    try:
        mod.run(link)
    except Exception as exc:                      # noqa: BLE001 - reported below
        error = f"{type(exc).__name__}: {exc}"
        print(f"[record] attack raised: {error}")
    finally:
        # Keep the tap open: the crash, and therefore the flag, often lands
        # after the attack script has said everything it wanted to say.
        link.pump(DRAIN_SECONDS)
        duration = time.time() - started
        link.close()
        proxy.stop.set()
        proxy_thread.join(timeout=2.0)
        writer.close()
        sim.terminate()
        try:
            sim.wait(timeout=5)
        except subprocess.TimeoutExpired:
            sim.kill()

    objective_met = (manifest.objective is not None
                     and manifest.objective in link.flags)
    meta = {
        "id": manifest.id,
        "title": manifest.title,
        "objective": manifest.objective,
        "objective_met": objective_met,
        "benign": manifest.benign,
        "impact": manifest.impact,
        "mav_msgs": list(manifest.mav_msgs),
        "mav_cmds": list(manifest.mav_cmds),
        "preconditions": list(manifest.preconditions),
        "expected_ack": manifest.expected_ack,
        "class_ref": manifest.class_ref,
        "tags": list(manifest.tags),
        "recorded_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "ctf_seed": range_seed(),
        "duration_seconds": round(duration, 2),
        "packets_attacker_to_vehicle": proxy.to_vehicle,
        "packets_vehicle_to_attacker": proxy.to_attacker,
        "pcap": pcap_path.name,
        "statustexts": link.statustexts,
        "flags_captured": sorted(link.flags),
        "error": error,
    }
    meta_path.write_text(json.dumps(meta, indent=2) + "\n")

    print(f"[record] {writer.packets} packets "
          f"({proxy.to_vehicle} up / {proxy.to_attacker} down) -> {pcap_path}")
    print(f"[record] objective {'MET' if objective_met else 'not met'}"
          f"{'' if manifest.objective else ' (benign control)'}")
    print(f"[record] metadata -> {meta_path}")
    return meta


if __name__ == "__main__":
    sys.path.insert(0, str(REPO))
    if len(sys.argv) != 2:
        raise SystemExit("usage: python -m capture.record <attack-id>")
    record(sys.argv[1])
