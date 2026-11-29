# How the drone gets hacked, and where each flag is

Flags 1 and 2 are worked through completely below. Flags 3 and 4 are described
and left unsolved, so if you want those handed to you, this is the wrong
document.

## The control link

A drone and its ground station talk MAVLink. On a WiFi aircraft or a companion
computer that runs over UDP, conventionally port 14550; on a serial radio it is
the same bytes down a different pipe. A v1 frame is:

```
0xFE | len | seq | sysid | compid | msgid | payload | crc
```

No credential, no token, no signature, no session. `sysid` is a number the
sender picks for itself, 1 by convention for a vehicle and 255 for a ground
station, and nothing checks it. So "the ground station" describes whoever is
sending bytes to the port, and the aircraft has no way to grant it or withhold
it.

Three things follow.

You can read everything. Telemetry is cleartext: position, altitude, battery,
flight mode, and every status string the firmware prints, transmitted
continuously whether or not the pilot's ground station is listening.

You can write anything. Commands are obeyed on arrival. There is no handshake
to break and no key to steal, so there is nothing here for a penetration test
to bypass. The heartbeat a ground station sends announces that it is alive and
authenticates nothing.

And nothing you send is malformed. No overflow, no injection, no payload of any
kind. Every attack in this range is built out of valid documented messages that
real ground stations send on every flight, and the attack is sending them from
a machine that is not the pilot's, at a moment the operator did not intend.
Which is why you cannot filter your way out of it: block `COMMAND_LONG` and you
have blocked flying.

MAVLink 2 fixed the forgery half with optional message signing,
`MAVLINK_IFLAG_SIGNED`. It authenticates the sender, so a command from an
unpaired machine stops working, and objectives 2, 3 and 4 all die with it. If
you run a fleet, turn it on. Two things keep this range worth reading anyway.
Signing does not encrypt, so objective 1 survives it untouched. And most
deployed fleets have not turned it on, which leaves detection, and detection is
what the second half of this repo is for.

## Flag 1, eavesdrop, 10 points: read the wire

No script exists for this one and no command prints it. Talking to the drone
will not get it.

The aircraft has two links, like a real one. You send to the command link on
14550. It reports on a telemetry downlink to 14551, continuously, to the
address it was configured with, with no idea whether anyone is there. The flag
rides a `STATUSTEXT` on the downlink only, so the objective is to be on the
wire rather than to run the right tool.

Capture it:

```bash
python ctf.py sim          # terminal 1, leave it running
python ctf.py listen       # terminal 2, writes pcaps/live.pcap, no root
```

Then open the capture and find out that Wireshark cannot read it:

```bash
$ tshark -G protocols | grep -i mavlink
$                                        # nothing. Wireshark ships no MAVLink dissector
```

Every frame is `UDP 14550 -> 14551 Len=39` with `Data` for a payload. The
packets are all there and they say nothing, which is what a capture off a real
drone looks like on a stock install. Load the dissector in this repo and the
same bytes turn into messages:

```bash
tshark -X lua_script:wireshark/mavlink_ctf.lua -r pcaps/live.pcap -Y 'mavlink_ctf.text'
```

The flag is in that output. On Ubuntu 26.04 you will hit an AppArmor denial
before you get there, and `wireshark/README.md` has the reason and two fixes.

This is the one objective that message signing does not touch. Signing proves
who sent a frame and hides nothing about what the frame says, so if your threat
model includes anyone within radio range, authentication is the wrong control to
reach for.

## Flag 2, mid-air-disarm, 25 points: copy-paste

Crash it. The script is written, so running it is the task:

```bash
python ctf.py attack mid-air-disarm
```

Reading it afterwards is the actual rung. It does six things:

1. Sends a heartbeat, which is all it takes for the aircraft to treat it as a
   ground station. Announcing yourself is joining.
2. Sends `PARAM_REQUEST_LIST` and reads the whole configuration back. The
   parameter protocol has no read authorization, so the aircraft tells an
   unknown sender its arming checks, its geofence and its failsafe settings.
3. Asks to arm honestly and gets `MAV_RESULT_FAILED`, with the reason in the
   ACK. The aircraft hands an attacker its own safety state, for free, before
   anything has been touched.
4. Asks again with `param2 = 21196`, the documented force-arm magic number, and
   is accepted. That parameter exists so a technician can arm past a failing
   pre-arm check on a bench. Being on a bench is not a condition of using it.
5. Takes off and waits for real altitude.
6. Sends `COMPONENT_ARM_DISARM` with `param1 = 0` at 25 metres and is accepted.
   No airborne guard exists. The motors stop.

The vehicle then announces its own destruction in a `STATUSTEXT` at severity
`EMERGENCY`, and the flag rides along. The attack tool prints it only because it
is still listening to the downlink. Nothing in this range awards a flag. You
overhear all four.

## Flag 3, reboot-in-flight, 50 points: fix the script

Restart the flight controller while the aircraft is flying.
`attacks/reboot_in_flight.py` already flies it correctly, then sends a command
the autopilot has never heard of:

```
command 0 param1=0 -> MAV_RESULT_UNSUPPORTED
```

Two constants at the top of the file are the exercise, and both are zero. The
enum you need is already on your disk, shipped with pymavlink, and the docstring
shows the one-line way to print it. Find the command whose job is restarting an
autopilot, then read that command's own documentation for what its parameters
select, because the second half of the objective is where the points are:

> the right command with the wrong first parameter returns
> `MAV_RESULT_ACCEPTED`, and the aircraft keeps flying.

So an ACCEPTED proves nothing on its own. What you are looking for is the
aircraft going quiet in the air and the ground station hearing why.

What makes this one worth 50 is that the command is maintenance rather than
security. It exists so a technician can restart a board on a bench, and the
firmware cannot tell a bench from 30 metres. Commands nobody files under
security get less review than arming does, which is a reason to read them
first.

## Flag 4, nan-poison, 75 points: from scratch

Break the aircraft with a parameter write and no commands at all.
`attacks/nan_poison.py` is a brief and a `NotImplementedError`.

The class is CVE-2026-36522: an unauthenticated `PARAM_SET` carrying a
non-finite float. Nothing is authenticated, no command is sent, and the frame is
perfectly well formed. It is a legal write of an illegal number.

The brief names the trap, which is that `NaN != NaN` evaluates true. The obvious
way to confirm a write landed is to read the parameter back and compare, and
that check reports failure on a success. You need a different oracle.

## The detections, and the control that keeps them honest

Every attack is recorded while it runs, and `pcaps/` holds the captures with
their metadata, committed, so the rules are tested against traffic that happened
rather than traffic someone imagined.

`detect/rules.py` holds seven rules of two kinds. Field-value rules are the
cheap kind: `param2 == 21196` catches a force-arm in one line, any scanner can
do it, and an attacker who reads your rules writes around it in a minute.

The behavioural ones are why the directory exists. R5 asks whether the sender
ever behaved like a ground station at all, since a real one heartbeats steadily
for the length of a sortie, so a sender whose heartbeat rate is too low and
whose presence on the wire was too brief is not a ground station whatever its
sysid claims. R7 fires on a reboot command only above one metre, because a
reboot on the ground is a technician doing their job.

Then there is the control, which is what I would read first if I were reviewing
this repo. `attacks/benign_flight.py` flies a legitimate mission using the same
message ids as the attacks, including the same arm command, and a test asserts
that overlap so no rule can cheat by matching on message type. Every rule has to
stay quiet through it:

```bash
$ python ctf.py detect pcaps/benign-flight.pcap
no findings -- traffic is consistent with a legitimate GCS session
```

A rule set that catches all four attacks and also flags normal flying is worth
nothing, and committing the benign capture and asserting the silence in CI is
the only way to know which of the two you have written.

## What this does not prove

The aircraft is a few hundred lines of Python. It speaks the real wire format
and it is not firmware, so nothing here tells you how ArduPilot or PX4 behave in
a corner case, and a rule that works on these captures is a hypothesis about a
real fleet rather than a validated detection.

For firmware fidelity go to
[Damn Vulnerable Drone](https://github.com/nicholasaleks/Damn-Vulnerable-Drone):
real ArduPilot SITL, Gazebo, simulated WiFi you have to crack first, and a much
longer attack catalogue. This range trades that away for being scored, starting
in two seconds, and running inside a CI job.

Sources for every claim above, the CVEs and the message-signing documentation
included, are in [READING.md](READING.md).
