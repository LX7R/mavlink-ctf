#!/usr/bin/env python3
"""
ctf.py -- one entry point for the range.

    python ctf.py objectives                 what the range asks of you
    python ctf.py sim                        start the target vehicle
    python ctf.py attack mid-air-disarm      run an attack at a running vehicle
    python ctf.py record mid-air-disarm      fresh vehicle + attack + pcap
    python ctf.py detect pcaps/*.pcap        read a capture back defensively
    python ctf.py verify                     flag check against your answers

`attack` needs a vehicle you started yourself, which is how you should work
while you are writing one: you watch the drone's console react in one terminal
and your own script in the other. `record` is the batch version -- it starts a
throwaway vehicle, runs the attack against it, and leaves you a pcap and a
metadata file. Use it once the attack works.
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent
sys.path.insert(0, str(REPO))


def cmd_objectives(args) -> int:
    from sim.flags import range_seed
    from sim.objectives import OBJECTIVES, TOTAL_POINTS
    from capture.record import attack_modules

    mods = attack_modules()
    status = {}
    for mod in mods.values():
        if mod.MANIFEST.objective:
            status[mod.MANIFEST.objective] = mod.MANIFEST

    print(f"MAVLink CTF -- {len(OBJECTIVES)} objectives, {TOTAL_POINTS} points, "
          f"seed={range_seed()}\n")
    for obj in OBJECTIVES.values():
        manifest = status.get(obj.id)
        if manifest is None:
            state = "no attack script"
        elif manifest.todo:
            state = f"TODO: attacks/{manifest.id.replace('-', '_')}.py"
        else:
            state = f"solved by attacks/{manifest.id.replace('-', '_')}.py"
        print(f"  [{obj.points:>3} pts] {obj.id:<15} {obj.title}")
        print(f"              status: {state}")
        if obj.win_rules:
            print(f"              must trip: {', '.join(obj.win_rules)}")
        if args.hints:
            print(f"              hint: {obj.hint}")
            if obj.note:
                print(f"              note: {obj.note}")
        print()
    if not args.hints:
        print("run with --hints for the nudges")
    return 0


def cmd_sim(args) -> int:
    from sim.vehicle import Vehicle
    try:
        Vehicle(port=args.port, quiet=False).run(args.max_seconds)
    except KeyboardInterrupt:
        print("\n[vehicle] shutting down")
    return 0


def cmd_attack(args) -> int:
    from attacks._harness import Link
    from capture.record import attack_modules

    mods = attack_modules()
    if args.id not in mods:
        print(f"unknown attack {args.id!r}. available: "
              f"{', '.join(sorted(mods))}")
        return 2
    link = Link(host=args.host, port=args.port)
    try:
        mods[args.id].run(link)
    except NotImplementedError as exc:
        print(f"\n{exc}")
        return 1
    finally:
        link.close()
    if link.flags:
        print("\nflags captured this run:")
        for objective, flag in sorted(link.flags.items()):
            print(f"  {objective:<15} {flag}")
    return 0


def cmd_record(args) -> int:
    from capture.record import record
    meta = record(args.id)
    return 0 if (meta["objective_met"] or meta["benign"]) else 1


def cmd_detect(args) -> int:
    from detect.detector import main as detect_main
    argv = list(args.pcap) + (["--json"] if args.json else [])
    return detect_main(argv)


def cmd_verify(args) -> int:
    """Check submitted flags without printing the answers."""
    from sim.flags import flag_for, range_seed
    from sim.objectives import OBJECTIVES, TOTAL_POINTS

    print(f"seed={range_seed()}")
    if not args.flag:
        print("usage: python ctf.py verify MAVCTF{...} [MAVCTF{...} ...]")
        return 2
    want = {flag_for(o): o for o in OBJECTIVES}
    score = 0
    for submitted in args.flag:
        objective = want.get(submitted.strip())
        if objective:
            points = OBJECTIVES[objective].points
            score += points
            print(f"  CORRECT  {objective:<15} +{points}")
        else:
            print(f"  wrong    {submitted}")
    print(f"\nscore: {score}/{TOTAL_POINTS}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("objectives", help="list objectives and progress")
    p.add_argument("--hints", action="store_true")
    p.set_defaults(func=cmd_objectives)

    p = sub.add_parser("sim", help="run the target vehicle")
    p.add_argument("--port", type=int, default=14550)
    p.add_argument("--max-seconds", type=float, default=None)
    p.set_defaults(func=cmd_sim)

    p = sub.add_parser("attack", help="run an attack at a running vehicle")
    p.add_argument("id")
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--port", type=int, default=14550)
    p.set_defaults(func=cmd_attack)

    p = sub.add_parser("record", help="fresh vehicle + attack + pcap")
    p.add_argument("id")
    p.set_defaults(func=cmd_record)

    p = sub.add_parser("detect", help="run the detections over captures")
    p.add_argument("pcap", nargs="+")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_detect)

    p = sub.add_parser("verify", help="check flags you captured")
    p.add_argument("flag", nargs="*")
    p.set_defaults(func=cmd_verify)

    args = ap.parse_args()
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
