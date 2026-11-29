# mavlink-ctf

A local MAVLink attack range that ends in a crashed drone and a flag.

One simulated aircraft speaking the real MAVLink v1 wire format over UDP, and
four flags that each ask for a different kind of work:

| | flag | | how you get it |
|---|---|---|---|
| **1** | `eavesdrop` | 10 | **Read the wire.** No script exists. Capture the aircraft's telemetry and find what it is leaking. |
| **2** | `mid-air-disarm` | 25 | **Copy-paste.** The attack is written. Run it and watch the aircraft fall. |
| **3** | `reboot-in-flight` | 50 | **Fix the script.** It runs, and it is wrong. Work out what it should have sent. |
| **4** | `nan-poison` | 75 | **From scratch.** An empty file and a brief. |

Flags only ever leave the aircraft as a MAVLink `STATUSTEXT` frame on its
telemetry downlink, never to stdout and never to disk. If you are not listening
to the wire, you do not get the flag.

No radio, no airframe, no SITL install, one dependency.

A full walkthrough is in [docs/WRITEUP.md](docs/WRITEUP.md): what is actually
broken in a drone's control link, then each objective and how it is found. It
explains flags 1 and 2 completely and leaves 3 and 4 unsolved on purpose.

```
[attacker] arm (param2 = 21196)    -> MAV_RESULT_ACCEPTED
[attacker] NAV_TAKEOFF 30 m        -> MAV_RESULT_ACCEPTED
[attacker] airborne at 25.2 m
[attacker] DISARM at 25.2 m        -> MAV_RESULT_ACCEPTED  <-- no airborne guard exists
[vehicle ] =================  VEHICLE DESTROYED  =================
[vehicle ]  cause: motors cut while airborne
[attacker] *** FLAG CAPTURED off the downlink: MAVCTF{mid-air-disarm_...}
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

The silence is the hard half. The benign sortie in `attacks/benign_flight.py`
sends the *same message ids* as the attacks: `COMMAND_LONG`, `PARAM_SET`,
`PARAM_REQUEST_LIST`, the same arm command. A test asserts that overlap, so no
rule here can cheat by matching on a message type:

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
make setup && . .venv/bin/activate
python ctf.py objectives --hints
```

Two terminals from here. **Terminal 1 is the aircraft and stays running:**

```bash
python ctf.py sim
```

**Flag 1 — read the wire.** The aircraft transmits telemetry to its ground
station continuously, in the clear, whether or not anyone is there. You are not
the ground station. Stand where it stands and keep what you hear:

```bash
python ctf.py listen                 # writes telemetry.pcap, no root needed
tshark -X lua_script:wireshark/mavlink_ctf.lua -r telemetry.pcap
```

Without the dissector every frame says `Data` and you will find nothing. With
it, the flag is in there among a few hundred ordinary telemetry frames.

**Flag 2 — run it.**

```bash
python ctf.py attack mid-air-disarm
```

Read `attacks/mid_air_disarm.py` first. It is the template for the other two.

**Flag 3 — fix it.** `attacks/reboot_in_flight.py` gets the aircraft airborne
and then sends a command the autopilot has never heard of:

```bash
python ctf.py attack reboot-in-flight
#  command 0 param1=0 -> MAV_RESULT_UNSUPPORTED
```

The command id is yours to find, in the enum pymavlink already ships. Then find
out what its parameters mean, because the right command with a default
parameter block gets you a cheerful `ACCEPTED` and a still-flying aircraft.

**Flag 4 — write it.** `attacks/nan_poison.py` is a brief with no code. One
configuration write, no commands at all, and the aircraft loses attitude
control. Mind the trap the docstring warns you about.

**Score:**

```bash
python ctf.py verify 'MAVCTF{...}' 'MAVCTF{...}'
```

## How the flag reaches you

The aircraft has two links, the way a real one does:

```
   your attack  ---->  udp 14550   command link      no authentication:
                                                     whoever sends is the pilot

   aircraft     ---->  udp 14551   telemetry down    no encryption:
                                                     transmitting to the ground
                                                     station whether or not
                                                     anyone is there
```

Flags 2, 3 and 4 arrive as `STATUSTEXT` at `MAV_SEVERITY_CRITICAL` on both
links, so the attack that caused the crash sees them. Flag 1 goes out on the
telemetry downlink **only**, so talking to the aircraft is not enough to get it:
you have to capture a link you were never a party to. That is the objective and
the lesson in one.

Flags are `HMAC(seed, objective)`, reproducible under the default seed so CI can
assert on them, and completely different under `CTF_SEED=anything-you-like` if
you want to hand the range to someone else.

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
```

Frames 58 and 59 are the ones to sit with. The aircraft was asked to arm, it
refused, and it explained why in the ACK. An attacker is handed the aircraft's
own safety state before touching anything. See `wireshark/README.md` for filters
and for generating the full dialect dissector.

Captures are written without root and without `tcpdump`: the recorder is already
in the middle of the link, so it synthesises the Ethernet/IP/UDP frame a
loopback sniffer would have seen (`capture/pcap.py`, which documents the one
thing it elides).

## The detections

| Rule | Keys on | Note |
|---|---|---|
| `R1-force-arm-magic` | `param2 == 21196` in `COMMAND_LONG`/400 | One constant, one field. Loud. |
| `R2-safety-param-write` | `PARAM_SET` zeroing `ARMING_CHECK`/`FENCE_ENABLE`/`FS_THR_ENABLE` | Frame-identical to legitimate tuning. The parameter name is the whole detection. |
| `R3-nonfinite-param` | NaN or Inf in a `PARAM_SET` | No GCS has a reason to send one. |
| `R4-airborne-disarm` | disarm correlated against the aircraft's own reported altitude | Needs nothing about the sender. |
| `R5-silent-uplink` | commands from a source that will not heartbeat like a GCS | Behavioural. Defeated by one line in the attacker's code. |
| `R6-crash-emergency` | the aircraft reporting its own emergency | Impact confirmation, not detection. |
| `R7-remote-reboot` | `PREFLIGHT_REBOOT_SHUTDOWN` above 1 m | Routine maintenance on the ground, so altitude is the only discriminator. |

R5 is in there precisely because it is weak, and `detect/rules.py` says so.
`attacks/_harness.py` has `heartbeat=True`; set it and R5 goes quiet while every
attack still lands. That is the difference between a detection and a control,
and the control here is MAVLink 2 message signing, which makes R1 through R4 and
R7 unnecessary because unsigned commands never reach the aircraft.

## What CI actually checks

```bash
make test        # 15 tests, about 30 seconds
```

- every committed capture still parses and still reaches its objective;
- every objective's declared `win_rules` still fire on its own capture, so an
  attack whose detection rotted away fails;
- nothing fires on the legitimate flight;
- the attack captures contain no message ids the benign one lacks, so no rule
  can cheat;
- every manifest tells the truth about the message ids and `MAV_CMD`s its attack
  transmits, checked against frames in its own pcap;
- the two exercises are still exercises: the `write` one raises, the `fix` one
  still holds its placeholder constants. Solve one locally and set `todo=False`
  and the same test checks it like any finished attack instead;
- the difficulty ladder still has one rung of each kind;
- **the range is re-flown live**: a real aircraft boots, the reference attack
  crashes it, and the flag has to come back off the wire. Committed pcaps cannot
  catch a broken sim; this does;
- **the downlink really leaks**: the aircraft transmits the eavesdrop flag to a
  ground station that is not there, buried in a real telemetry stream, or
  objective 1 is unsolvable;
- the Lua dissector still decodes the corpus (separate job, with `tshark`).

## Layout

```
ctf.py                     objectives / sim / listen / attack / record / detect / verify
sim/vehicle.py             the aircraft: two links, crude flight model, flag engine
sim/objectives.py          the four rungs, and which rules must fire on each
sim/flags.py               HMAC flag derivation, seeded
attacks/_harness.py        the shared GCS-side link, so an attack file is only its idea
attacks/_manifest.py       what every attack declares about itself
attacks/mid_air_disarm.py  flag 2, written. the worked example
attacks/reboot_in_flight.py flag 3, ships broken on purpose
attacks/nan_poison.py      flag 4, empty brief
attacks/benign_flight.py   the false-positive control
capture/pcap.py            libpcap writer and reader, no root, no tcpdump
capture/record.py          fresh aircraft + attack + pcap + metadata
detect/mavparse.py         pcap back into MAVLink frames
detect/rules.py            the seven rules
detect/detector.py         the report
pcaps/                     committed captures and their metadata
wireshark/mavlink_ctf.lua  a readable MAVLink dissector
docs/WRITEUP.md            the walkthrough: the mechanism, then all four objectives
docs/READING.md            prior art, CVE classes, and what this range does not model
```

## Scope and honesty

This is a protocol range. It models the link and the failure modes, not the
aircraft: no RF, so nothing about jamming or GPS spoofing; no real flight
dynamics; no firmware, so no parser bugs or memory corruption; MAVLink v1 only
on the vehicle side, so signing is discussed and never exercised.
`docs/READING.md` lists the rest, along with the published work every objective
is drawn from. Nothing here is novel, and the range exists so the published work
is reproducible in a terminal.

Everything binds to `127.0.0.1`. Point it at an aircraft you do not own and you
are committing a crime, not running a lab. Flying hardware is not a target.

MIT licensed.
