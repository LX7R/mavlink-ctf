#!/usr/bin/env python3
"""
detector.py -- read a capture, print what happened and what should have alerted.

    python ctf.py detect pcaps/mid-air-disarm.pcap
    python ctf.py detect pcaps/benign-flight.pcap --json

The summary comes first and the findings second, on purpose. A finding without
the traffic profile around it is unreviewable: "a disarm at 25 m" means one
thing on a link carrying a single commanding source and something else on a
link where three ground stations are fighting over the aircraft.

Flag STATUSTEXTs are reported separately as range artefacts, never as findings.
A real vehicle does not emit flags, and a rule that keyed on them would score
100% here and 0% everywhere else.
"""
from __future__ import annotations

import argparse
import json
from collections import Counter
from pathlib import Path

from detect.mavparse import frames, text_of
from detect.rules import run_all
from sim.flags import is_flag


def analyse(path: str | Path) -> dict:
    fs = frames(path)
    findings = run_all(fs)
    up = [f for f in fs if f.up]
    down = [f for f in fs if not f.up]
    duration = (fs[-1].ts - fs[0].ts) if fs else 0.0
    flags = [text_of(f.msg) for f in down
             if f.type == "STATUSTEXT" and is_flag(text_of(f.msg))]
    return {
        "pcap": str(path),
        "frames": len(fs),
        "uplink_frames": len(up),
        "downlink_frames": len(down),
        "duration_seconds": round(duration, 2),
        "uplink_sources": sorted({f"sys{f.sysid}/comp{f.compid}" for f in up}),
        "downlink_sources": sorted({f"sys{f.sysid}/comp{f.compid}"
                                    for f in down}),
        "uplink_message_mix": dict(Counter(f.type for f in up).most_common()),
        "downlink_message_mix": dict(Counter(f.type for f in down)
                                     .most_common()),
        "range_artifacts": flags,
        "rules_fired": sorted({f.rule for f in findings}),
        "findings": [
            {"rule": f.rule, "severity": f.severity,
             "at_second": round(f.ts - fs[0].ts, 2) if fs else 0.0,
             "source": f"sys{f.source[0]}/comp{f.source[1]}",
             "detail": f.detail, "why": f.why}
            for f in findings
        ],
    }


def print_report(result: dict) -> None:
    print(f"capture   {result['pcap']}")
    print(f"frames    {result['frames']} "
          f"({result['uplink_frames']} up / {result['downlink_frames']} down) "
          f"over {result['duration_seconds']}s")
    print(f"uplink    {', '.join(result['uplink_sources']) or 'none'}")
    print(f"downlink  {', '.join(result['downlink_sources']) or 'none'}")
    if result["uplink_message_mix"]:
        mix = ", ".join(f"{k}x{v}"
                        for k, v in result["uplink_message_mix"].items())
        print(f"uplink mix {mix}")
    print()

    if not result["findings"]:
        print("no findings -- traffic is consistent with a legitimate GCS "
              "session")
    else:
        print(f"{len(result['findings'])} finding(s), "
              f"{len(result['rules_fired'])} rule(s) fired:")
        for item in result["findings"]:
            print(f"\n  [{item['severity'].upper():<6}] {item['rule']}  "
                  f"t+{item['at_second']}s  from {item['source']}")
            print(f"           {item['detail']}")
            if item["why"]:
                for line in _wrap(item["why"], 66):
                    print(f"           {line}")

    if result["range_artifacts"]:
        print("\nrange artefacts (not findings -- real vehicles do not emit "
              "flags):")
        for text in result["range_artifacts"]:
            print(f"  {text}")


def _wrap(text: str, width: int) -> list[str]:
    words, lines, current = text.split(), [], ""
    for word in words:
        if len(current) + len(word) + 1 > width:
            lines.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    if current:
        lines.append(current)
    return lines


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="MAVLink capture detector")
    ap.add_argument("pcap", nargs="+")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)
    results = [analyse(p) for p in a.pcap]
    if a.json:
        print(json.dumps(results if len(results) > 1 else results[0],
                         indent=2))
        return 0
    for i, result in enumerate(results):
        if i:
            print("\n" + "-" * 72 + "\n")
        print_report(result)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
