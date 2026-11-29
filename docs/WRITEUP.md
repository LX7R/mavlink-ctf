# How you hack a drone, and how each flag in this range is found

A walkthrough of the range. The first half is the mechanism: what is actually
broken in a drone's control link and why sending ordinary messages is the whole
attack. The second half is the four flags, what each one asks for, and how you
go about finding it.

Flags 1 and 2 are explained in full. Flags 3 and 4 are explained but **not
solved**: you get the task, the reasoning, and where to look, and no answer.
A write-up that hands over its own flags turns the range into reading material.

---

## Part 1. The mechanism

### The control link

A drone and its ground station talk MAVLink. On a WiFi-linked aircraft or a
companion computer it runs over UDP, conventionally port 14550; on a serial
radio it is the same bytes down a different pipe. A MAVLink v1 frame is:

```
0xFE | len | seq | sysid | compid | msgid | payload | crc
```

Look at that frame and notice what is not in it. There is no credential, no
token, no signature, no session. The `sysid` field is a number the sender picks
for itself: a vehicle usually says 1 and a ground station usually says 255.
Nothing checks it. It is a label on an envelope, not a signature on a letter.

So the ground station is not a role the aircraft grants to anybody. It is a
description of whoever is sending bytes to the port.

### What follows from that

**You can read everything.** Telemetry is cleartext. Position, altitude,
battery, flight mode, and every status string the firmware prints go out on the
downlink continuously, whether or not the pilot's ground station is listening.
Operators who assume otherwise assume it from a product page, not from the
protocol.

**You can write anything.** Commands are obeyed on arrival. There is no
handshake to break and no key to steal, which means there is also nothing for a
penetration test to *bypass*. The heartbeat a ground station sends is a liveness
announcement, not an authentication.

**Nothing you send is malformed.** This is the part that surprises people. There
is no overflow here, no injection, no payload. Every attack in this range is
made of valid, ordinary, documented messages that any real ground station sends
every time it flies. The attack is sending them from a machine that is not the
pilot's, in an order and at a moment the operator did not intend.

That is also why you cannot defend this by filtering message types. The messages
are legitimate. Block `COMMAND_LONG` and you have blocked flying.

### The actual fix, and why the range still exists

MAVLink 2 added optional message signing, `MAVLINK_IFLAG_SIGNED`. That is the
real control: it authenticates the sender, so a forged command from an unpaired
machine stops working. If you are operating a fleet, turn it on. Everything in
objectives 2, 3 and 4 dies when you do.

Two caveats are why this repo is worth reading anyway. First, signing
authenticates but does not encrypt, so objective 1, eavesdropping, survives
message signing completely. Second, most deployed fleets have not enabled it,
and a control you have not deployed is not a control you have. Which leaves
detection, and detection is the half of this that nobody packages.

---

## Part 2. The flags

Start the aircraft in one terminal and leave it running:

```bash
python ctf.py sim
```

### Flag 1. `eavesdrop` (10 points, read the wire)

**What it asks.** Find what the aircraft is leaking. There is no script for this
objective and no command that produces it. Talking to the drone will never hand
it to you.

**Why it is built that way.** The aircraft has two links, like a real one. The
command link on 14550 is where you send things. The telemetry downlink on 14551
is where it reports, continuously, to the ground station address it was
configured with, with no idea whether anyone is there. The flag rides in a
`STATUSTEXT` on the downlink only. So the objective is not "run the recon tool",
it is "be on the wire".

**How you find it.** Capture the downlink:

```bash
python ctf.py listen          # writes pcaps/live.pcap, no root needed
```

Then open the capture and hit the wall that makes this objective worth having:

```bash
$ tshark -G protocols | grep -i mavlink
$                                        # nothing. Wireshark ships no MAVLink dissector
```

Every frame reads `UDP 14550 -> 14551 Len=39`, and `Data` for a payload. The
packets are right there and they say nothing, which is exactly what a real
capture of a real drone looks like on a stock Wireshark install. Load the
dissector in this repo and the same bytes become messages:

```bash
tshark -X lua_script:wireshark/mavlink_ctf.lua -r pcaps/live.pcap -Y 'mavlink_ctf.text'
```

The flag is in the output. On Ubuntu 26.04 you will hit an AppArmor denial
first; `wireshark/README.md` explains it, and it is a confinement policy, not a
broken dissector.

**What it teaches.** This is the one objective that message signing does not
fix. Signing proves who sent a frame; it does not hide what the frame says. If
your threat model includes somebody within radio range, authentication is not
the control you need.

### Flag 2. `mid-air-disarm` (25 points, copy-paste)

**What it asks.** Crash it. The attack is written, and running it is the whole
task:

```bash
python ctf.py attack mid-air-disarm
```

**What the script actually does**, because reading it is the point of the rung:

1. Sends a heartbeat, so the aircraft treats the attacker as a ground station.
   There is nothing to defeat here. Announcing yourself *is* joining.
2. Sends `PARAM_REQUEST_LIST` and reads the aircraft's entire configuration.
   The parameter protocol has no read authorization: the aircraft tells an
   unknown sender its arming checks, its geofence, its failsafe settings.
3. Asks to arm honestly, and is refused. `MAV_RESULT_FAILED`, and the ACK
   explains why. Sit with that for a second. The aircraft hands an attacker its
   own safety state, for free, before anything has been touched.
4. Asks again with `param2 = 21196`, the documented force-arm magic number, and
   is accepted. That parameter exists so a technician can arm past a failing
   pre-arm check on a bench. It is not conditioned on being on a bench.
5. Takes off, waits for real altitude.
6. Sends `COMPONENT_ARM_DISARM` with `param1 = 0` at 25 metres, and is accepted.
   There is no airborne guard. The motors stop.

**How the flag reaches you.** The vehicle announces its own destruction in a
`STATUSTEXT` with severity `EMERGENCY`, and the flag rides along. The attack
tool prints it only because it is still listening to the downlink. Same rule as
flag 1: nothing is awarded, everything is overheard.

### Flag 3. `reboot-in-flight` (50 points, fix the script)

**What it asks.** Restart the flight controller while the aircraft is flying.
`attacks/reboot_in_flight.py` exists and runs. It arms, takes off, climbs, and
then sends a command the autopilot does not recognise:

```
command 0 param1=0 -> MAV_RESULT_UNSUPPORTED
```

Two constants at the top of the file are the exercise, and both are zero.

**How to approach it.** The enum you need is already on your disk, installed
with pymavlink; the docstring in the file shows the one-line way to print it.
Find the command whose job is restarting an autopilot. Then read that command's
own documentation for what its parameters select, because the second half of
this objective is a trap worth the points:

> the right command with the wrong first parameter returns
> `MAV_RESULT_ACCEPTED`, and the aircraft keeps flying.

An ACCEPTED is not success. Success is the aircraft going quiet in the air and
the ground hearing why. If you are reading an ACK and calling it a result, this
rung is where that habit costs you.

**What it teaches.** The command is maintenance, not security. It exists so a
technician can restart a board on a bench, and the firmware cannot tell a bench
from 30 metres. Commands nobody files under "security" get less review than
arming does, which is what makes them worth looking at first.

No answer here, deliberately.

### Flag 4. `nan-poison` (75 points, from scratch)

**What it asks.** Break the aircraft with a parameter write and no commands at
all. `attacks/nan_poison.py` is a brief and a `NotImplementedError`. You write
it.

**The class.** CVE-2026-36522: an unauthenticated `PARAM_SET` carrying a
non-finite float. No authentication is involved, no command is sent, and
nothing about the frame is malformed. It is a legal write of an illegal number.

**The trap, which the brief names.** `NaN != NaN` is true. The obvious way to
confirm a write landed is to read the parameter back and compare, and that check
will tell you you failed when you succeeded. Build a different oracle.

No answer here either.

---

## Part 3. The half that is not an attack

Each attack is recorded as it runs. `pcaps/` holds the captures and their
metadata, committed, so the detections are tested against traffic that actually
happened rather than traffic someone imagined.

`detect/rules.py` is seven rules, and they split into two kinds.

**Field-value rules are the easy half.** `param2 == 21196` catches a force-arm
and takes one line. Any scanner can do this, and an attacker who reads your
rules writes around it in a minute.

**Behavioural rules are the half worth writing.** R5 asks whether the sender
ever behaved like a ground station at all: a real one heartbeats steadily for
the length of a sortie, so a sender whose heartbeat rate is too low *and* whose
presence on the wire was too brief is not a ground station, whatever its sysid
says. R7 fires on a reboot command only above one metre, because a reboot on the
ground is a technician doing their job. Altitude is the entire discriminator,
not the message id.

And the control, which is the part I would look at first if I were reviewing
this repo. `attacks/benign_flight.py` is a legitimate mission that sends the
same message ids as the attacks, including the same arm command, and a test
asserts that overlap so no rule can cheat by matching on a message type. The
rules must stay silent through it:

```bash
$ python ctf.py detect pcaps/benign-flight.pcap
no findings -- traffic is consistent with a legitimate GCS session
```

A rule set that catches every attack and also flags normal flying is worth
nothing, and the only way to know which one you have written is to commit the
benign capture and assert the silence in CI.

---

## Part 4. What this does not prove

The aircraft here is a few hundred lines of Python. It speaks the real wire
format, and it is not firmware. Nothing in this repo tells you how ArduPilot or
PX4 behave in a corner case, and a detection that works on these captures is a
starting hypothesis against a real fleet, not a validated rule.

For firmware fidelity, go to
[Damn Vulnerable Drone](https://github.com/nicholasaleks/Damn-Vulnerable-Drone):
real ArduPilot SITL, Gazebo, simulated WiFi you have to crack first, and a far
longer attack catalogue. This range trades that fidelity for three things it
cannot have: it is scored, it starts in two seconds, and the whole thing runs
inside a CI job.

Sources for every claim above, including the CVEs and the message-signing
documentation, are in [READING.md](READING.md).
