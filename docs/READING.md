# Where the attacks come from

Nothing in this range is novel. Every objective mirrors published work, and
the point of the range is to make that work reproducible on a laptop with no
radio and no airframe. Sources, so you can check the claims rather than take
them from me.

## The protocol

- **MAVLink v1 has no authentication.** Not a vulnerability in any one
  autopilot: the frame has no credential field, so a system id is a label and
  nothing more. MAVLink 2 adds optional message signing
  (`MAVLINK_IFLAG_SIGNED`), which is the actual fix for objectives
  `mid-air-disarm`, `reboot-in-flight` and `nan-poison`. It does nothing for
  `eavesdrop`: signing authenticates, it does not encrypt, so the telemetry
  stays readable to anyone in range either way.
  <https://mavlink.io/en/guide/message_signing.html>
- **The parameter protocol has no read authorisation.** `PARAM_REQUEST_LIST`
  is answered by any autopilot that receives it.
  <https://mavlink.io/en/services/parameter.html>

## Prior art, and how this range differs

- **[Damn Vulnerable Drone](https://github.com/nicholasaleks/Damn-Vulnerable-Drone)**
  — the reference intentionally-vulnerable drone environment: full
  ArduPilot SITL plus Gazebo, a web UI, and a long attack catalogue including
  MAVLink command injection. Much more faithful than this repo and much
  heavier. Use it to practise against something close to real firmware.
  *This range is not trying to replace it:* it ships committed captures and
  detections for a handful of attacks, and it runs in two seconds with one
  dependency.
- **[mavsniff](https://github.com/dronetag/mavsniff)** — capture and replay
  MAVLink to and from pcap, and `mavsniff wsplugin` installs a generated
  Wireshark dissector. The right tool if you want the whole dialect decoded;
  `wireshark/mavlink_ctf.lua` here is deliberately small enough to read.
- **[4D-Fuzzer](https://github.com/BOB4Drone/4D-Fuzzer)** — Python MAVLink
  fuzzer. The natural next step past this range: these attacks are
  hand-built valid frames, fuzzing is what finds the invalid ones that matter.
- **[MAVSec](https://github.com/aniskoubaa/mavsec)** — the defensive
  counterpart: encryption for MAVLink 2.0, benchmarked against ArduPilot.

## The bug classes behind the objectives

- **`eavesdrop` — no confidentiality.** MAVLink has no encryption at all.
  Position, battery, mode, and every status message the firmware prints are
  readable by anyone within radio range or on the same network. Operators who
  assume otherwise are assuming it from the vendor's marketing, not from the
  protocol.
- **`reboot-in-flight` — MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN (246)** is accepted
  with no airborne guard. It exists so a technician can restart a board on a
  bench, and the firmware cannot tell a bench from 30 metres. Worth noticing
  that this is not a "security" command at all, which is exactly why it gets
  less review than arming does.
  <https://mavlink.io/en/messages/common.html#MAV_CMD_PREFLIGHT_REBOOT_SHUTDOWN>

- **`nan-poison` — CVE-2026-36522**: unauthenticated non-finite float in
  `PARAM_SET` against ArduPlane SITL. Read the PoC author's own impact
  statement before you reach for this class in a report: denial of service in
  the simulator, silent integrity corruption on hardware, *not* code
  execution.
- **CVE-2026-32743**: PX4 MAVLink buffer overflow (DoS). A parsing bug rather
  than a protocol one — the other half of drone attack surface, and not
  modelled here.
  <https://infosecwriteups.com/analyzing-cve-2026-32743-px4-mavlink-buffer-overflow-dos-bda648238293>
- **Reverse Engineering and Control-Aware Security Analysis of the ArduPilot
  UAV Framework** (arXiv:2512.01164) — SITL experiments where message
  injection, hijacking and DoS compromise vehicles in flight. The academic
  version of what `mid-air-disarm` does in forty lines.
- **Fuzzing MAVLink against ArduCopter SITL** — Domin, Marin and Symeonidis.
  <https://orbilu.uni.lu/bitstream/10993/37613/1/article-2667.pdf>
- **IMUFUZZER** (ASE'25) — sensor signal injection rather than MAVLink: 23
  successful attacks against ArduPilot. A reminder that the radio link is only
  one of the inputs a flight controller trusts.

## What this range does not model

Worth stating plainly, because a lab that pretends to be complete teaches
false confidence:

- no RF layer, so nothing about jamming, GPS spoofing, or the 2.4/5.8 GHz
  control link itself;
- no real flight dynamics, so attacks whose effect depends on aerodynamics or
  on the EKF's actual behaviour cannot be judged here;
- no firmware, so no parser bugs, no memory corruption, no bootloader, and
  nothing about secure boot or signed firmware;
- MAVLink v1 only on the vehicle side, so signing is discussed and never
  exercised;
- the pre-arm interlock is modelled (`ARMING_CHECK` can be written to 0, which
  lets you arm with no magic number and leaves the aircraft weakened after you
  disconnect) but carries no flag. It is a stretch goal: try it and watch which
  detection rule changes;
- the companion computer, the GCS software itself and the cloud side of a
  commercial drone fleet are all out of scope, and in a real engagement they
  are usually where the interesting findings are.
