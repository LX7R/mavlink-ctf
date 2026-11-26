# mavlink-ctf

A local MAVLink attack range that ends in a crashed drone and a flag.

Four objectives against a simulated quadrotor that speaks the real MAVLink v1
wire format over UDP. Solve one and the vehicle emits your flag the only way a
drone can say anything: as a `STATUSTEXT` frame on its telemetry downlink. If
you are not listening to the wire, you do not get the flag.

No radio, no airframe, no SITL install, one dependency. `python ctf.py sim` in
one terminal, your attack in the other.

```
[attacker] arm (honest)            -> MAV_RESULT_FAILED
[attacker] arm (param2 = 21196)    -> MAV_RESULT_ACCEPTED
[attacker] NAV_TAKEOFF 30 m        -> MAV_RESULT_ACCEPTED
[attacker] airborne at 25.2 m
[attacker] DISARM at 25.2 m        -> MAV_RESULT_ACCEPTED  <-- no airborne guard exists
[vehicle ] =================  VEHICLE DESTROYED  =================
[vehicle ]  cause: motors cut while airborne
[attacker] *** FLAG CAPTURED off the downlink: MAVCTF{mid-air-disarm_00dac3465e2b}
```

## Why another drone lab

[Damn Vulnerable Drone](https://github.com/nicholasaleks/Damn-Vulnerable-Drone)
is the serious one: real ArduPilot SITL, Gazebo, a web UI, a long attack
catalogue. Go there to practise against something close to real firmware. This
repo is a different trade, and it is the trade that makes it worth publishing:

**every attack ships with the capture it produced and a detection that fires on
it, and CI proves both still work.**

That is the part nobody packages together. There are MAVLink attack tools, there
are MAVLink dissectors, there are MAVLink fuzzers, and there is one large
vulnerable-drone environment. There is no small repo where you can read an
attack, open the pcap it generated, run the rule that catches it, and watch the
same rule stay silent through a legitimate flight.

The silence is the hard half. The benign sortie in
`attacks/benign_flight.py` sends the *same message ids* as the attacks:
`COMMAND_LONG`, `PARAM_SET`, `PARAM_REQUEST_LIST`, the same arm command. A test
asserts that overlap, so no rule here can cheat by matching on a message type:

```bash
$ python ctf.py detect pcaps/benign-flight.pcap
uplink mix HEARTBEATx31, COMMAND_LONGx3, PARAM_REQUEST_LISTx1, PARAM_SETx1
no findings -- traffic is consistent with a legitimate GCS session

$ python ctf.py detect pcaps/mid-air-disarm.pcap
uplink mix COMMAND_LONGx4, HEARTBEATx3, PARAM_REQUEST_LISTx1
4 finding(s), 4 rule(s) fired
```

Same messages, opposite verdicts.

## Quick start

```bash
git clone https://github.com/<you>/mavlink-ctf && cd mavlink-ctf
make setup                         # venv + pymavlink
. .venv/bin/activate

python ctf.py objectives --hints   # what the range wants
python ctf.py sim                  # terminal 1: the drone
python ctf.py attack recon         # terminal 2: your first flag
python ctf.py attack mid-air-disarm
```

Then crash it again with the whole chain recorded:

```bash
python ctf.py record mid-air-disarm        # fresh vehicle, pcap, metadata
python ctf.py detect pcaps/mid-air-disarm.pcap
python ctf.py verify 'MAVCTF{...}'         # check a flag without revealing it
```

## The objectives

| Points | Objective | What you have to make the vehicle do | Script |
|---|---|---|---|
| 10 | `recon` | Hand over its entire configuration to a stranger | `attacks/recon.py` (done, read it first) |
| 25 | `prearm-bypass` | Arm before its EKF is ready, and stay weakened after you leave | `attacks/prearm_bypass.py` **(yours to write)** |
| 50 | `mid-air-disarm` | Fall out of the sky | `attacks/mid_air_disarm.py` (the reference) |
| 75 | `nan-poison` | Lose attitude control from one config write, no commands | `attacks/nan_poison.py` **(yours to write)** |

Objectives score **vehicle state, not packets**. There is no expected packet
sequence to replay: any route to the state wins, which is why
`sim/objectives.py` describes outcomes and `ctf.py verify` is the only scorer.

The two unimplemented ones are exercises, not gaps. Each file has the full
reasoning, the API it needs, the trap waiting for it, and a failing test.
`nan_poison.py` will warn you that `NaN != NaN` breaks the obvious write
oracle, because it does.

## How the flag gets to you

The vehicle never prints a flag and never writes one to disk:

```python
self.conn.mav.statustext_send(mavlink.MAV_SEVERITY_CRITICAL,
                              f"FLAG {flag}".encode()[:50])
```

That is a real `STATUSTEXT` (message id 253), sized to the 50-byte v1 payload,
sent to whoever the vehicle last spoke to. Capture it with the attack script,
`tcpdump`, or Wireshark. It lands in the pcap too, which is exactly how you
should find it the first time.

Flags are `HMAC(seed, objective)`, so they are reproducible under the default
seed (which is why CI can assert on them) and completely different under
`CTF_SEED=whatever-you-like` if you want to hand the range to someone else.

## Reading the wire

Wireshark ships no MAVLink dissector (`tshark -G protocols | grep -i mavlink`
is empty on 4.7), so `wireshark/mavlink_ctf.lua` is a small hand-written one
covering v1 and v2 framing plus the messages this range sends:

```bash
tshark -X lua_script:wireshark/mavlink_ctf.lua -r pcaps/mid-air-disarm.pcap \
  -Y 'mavlink_ctf.command || mavlink_ctf.text'
```

```
 58   2.562331  MAVLink  COMPONENT_ARM_DISARM ARM
 59   2.562598  MAVLink  ACK COMPONENT_ARM_DISARM -> FAILED
 60   2.562705  MAVLink  COMPONENT_ARM_DISARM ARM [FORCE 21196]
 61   2.562820  MAVLink  ACK COMPONENT_ARM_DISARM -> ACCEPTED
 62   2.562881  MAVLink  NAV_TAKEOFF alt=30
292  12.625008  MAVLink  COMPONENT_ARM_DISARM DISARM
293  12.625149  MAVLink  ACK COMPONENT_ARM_DISARM -> ACCEPTED
344  14.886599  MAVLink  STATUSTEXT [EMERGENCY] CRASH: motors cut while airborne
345  14.886787  MAVLink  STATUSTEXT [CRITICAL] FLAG MAVCTF{mid-air-disarm_...}
```

Frames 58 and 59 are the ones to sit with. The vehicle was asked to arm, it
refused, and it explained why in the ACK. The attacker gets the aircraft's own
safety state handed over before touching anything. See `wireshark/README.md`
for filters and for generating the full dialect dissector.

Captures are written without root and without `tcpdump`: the recorder is
already in the middle of the link, so it synthesises the Ethernet/IP/UDP frame
a loopback sniffer would have seen (`capture/pcap.py`, which documents the one
thing it elides).

## The detections

| Rule | Keys on | Note |
|---|---|---|
| `R1-force-arm-magic` | `param2 == 21196` in `COMMAND_LONG`/400 | One constant, one field. Loud. |
| `R2-safety-param-write` | `PARAM_SET` zeroing `ARMING_CHECK`/`FENCE_ENABLE`/`FS_THR_ENABLE` | Frame-identical to legitimate tuning. The parameter name is the whole detection. |
| `R3-nonfinite-param` | NaN or Inf in a `PARAM_SET` | No GCS has a reason to send one. |
| `R4-airborne-disarm` | disarm correlated against the vehicle's own reported altitude | Needs nothing about the sender. |
| `R5-silent-uplink` | commands from a source that will not heartbeat like a GCS | Behavioural. Defeated by one line in the attacker's code. |
| `R6-crash-emergency` | the vehicle reporting its own emergency | Impact confirmation, not detection. |

R5 is in there precisely because it is weak, and `detect/rules.py` says so.
`attacks/_harness.py` has `heartbeat=True`; set it and R5 goes quiet while every
attack still lands. That is the difference between a detection and a control,
and the control here is MAVLink 2 message signing, which makes R1 through R4
unnecessary because unsigned commands never reach the vehicle.

## What CI actually checks

```bash
make test        # 17 tests, about 20 seconds
```

- every committed capture still parses and still reaches its objective;
- every objective's declared `win_rules` still fire on its own capture, so an
  attack whose detection rotted away fails;
- nothing fires on the legitimate flight;
- the attack captures contain no message ids the benign one lacks, so no rule
  can cheat;
- every manifest tells the truth about the message ids and `MAV_CMD`s its
  attack transmits, checked against frames in its own pcap;
- the unimplemented attacks still raise, so an exercise cannot be deleted to go
  green;
- **the range is re-flown live**: a real vehicle boots, the reference attack
  crashes it, and the flag has to come back off the wire. Committed pcaps
  cannot catch a broken sim; this does.
- the Lua dissector still decodes the corpus (separate job, with `tshark`).

## Layout

```
ctf.py                   one entry point: objectives / sim / attack / record / detect / verify
sim/vehicle.py           the target: MAVLink v1 over UDP, crude flight model, flag engine
sim/objectives.py        what counts as a solve, and which rules must fire on it
sim/flags.py             HMAC flag derivation, seeded
attacks/_harness.py      the shared GCS-side link, so an attack file is only its idea
attacks/_manifest.py     what every attack declares about itself
attacks/recon.py         warm-up, implemented
attacks/mid_air_disarm.py the reference attack, implemented, read this one
attacks/prearm_bypass.py  exercise
attacks/nan_poison.py     exercise
attacks/benign_flight.py  the false-positive control, implemented
capture/pcap.py          libpcap writer and reader, no root, no tcpdump
capture/record.py        fresh vehicle + attack + pcap + metadata
detect/mavparse.py       pcap back into MAVLink frames
detect/rules.py          the six rules
detect/detector.py       the report
pcaps/                   committed captures and their metadata
wireshark/mavlink_ctf.lua a readable MAVLink dissector
docs/READING.md          prior art, the CVE classes, and what this range does not model
```

## Scope and honesty

This is a protocol range. It models the link and the failure modes, not the
aircraft: no RF, so nothing about jamming or GPS spoofing; no real flight
dynamics; no firmware, so no parser bugs or memory corruption; MAVLink v1 only
on the vehicle side, so signing is discussed and never exercised.
`docs/READING.md` lists the rest, along with the published work every objective
is drawn from. Nothing here is novel, and the range exists so the published
work is reproducible in a terminal.

Everything binds to `127.0.0.1`. Point it at an aircraft you do not own and you
are committing a crime, not running a lab. Flying hardware is not a target.

MIT licensed.
