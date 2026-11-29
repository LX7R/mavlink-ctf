# Reading the captures

Wireshark does not ship a MAVLink dissector. Check your build:

```bash
tshark -G protocols | grep -i mavlink      # no output on Wireshark 4.7
```

Without one, every frame in `pcaps/` is `UDP → Data` and the captures are
useless. Three ways to fix that, cheapest first.

## 1. The dissector in this directory

`mavlink_ctf.lua` covers the MAVLink v1 and v2 framing and the dozen messages
this range actually sends. It is hand-written so you can read the frame layout
off it, including the field-ordering rule that catches everyone: the generator
sorts payload fields widest-first, which is why `COMMAND_LONG` puts seven
floats ahead of the `uint16 command`.

```bash
# one-shot
tshark -X lua_script:wireshark/mavlink_ctf.lua -r pcaps/mid-air-disarm.pcap
wireshark -X lua_script:wireshark/mavlink_ctf.lua pcaps/mid-air-disarm.pcap

# always on
mkdir -p ~/.local/lib/wireshark/plugins
cp wireshark/mavlink_ctf.lua ~/.local/lib/wireshark/plugins/
```

### "You don't have permission to read the file"

Ubuntu 26.04 confines tshark with an enforcing AppArmor profile,
`/etc/apparmor.d/tshark` plus a `tshark//dumpcap` child. The profile carries no
file read rules of its own: reads under `/tmp` come from
`include <abstractions/user-tmp>`, and nothing in it grants your home
directory. So tshark is denied a capture you own and reports it as a permission
error, which it is, but not the kind the message suggests. Verified on Ubuntu
26.04.1 with TShark 4.6.4; the same binary on 24.04 reads the clone fine.

Stage the two files where the profile already permits reads:

```bash
mkdir -p /tmp/mavctf
cp wireshark/mavlink_ctf.lua pcaps/mid-air-disarm.pcap /tmp/mavctf/
tshark -X lua_script:/tmp/mavctf/mavlink_ctf.lua -r /tmp/mavctf/mid-air-disarm.pcap
```

The CI job in this repo takes that route, because it needs no privileges. To
grant your own files instead, the profile ends its top-level block with
`include if exists <local/tshark>`, so create that file once:

```bash
echo 'owner @{HOME}/** r,' | sudo tee /etc/apparmor.d/local/tshark
sudo apparmor_parser -r /etc/apparmor.d/tshark
```

Keep the `owner` keyword. Without it you have just let tshark read every
user's files.

## 2. The generated dissector, for real work

For anything outside this range, generate the full dialect:

```bash
pip install pymavlink
python -m pymavlink.tools.mavgen --lang=WLua --wire-protocol=2.0 \
  --output=mavlink_full \
  "$(python -c 'import pymavlink,os;print(os.path.dirname(pymavlink.__file__))')/message_definitions/v1.0/ardupilotmega.xml"
```

Or install the one from `mavsniff`: `pip install mavsniff && mavsniff wsplugin`.

## 3. Filters worth keeping

With `mavlink_ctf.lua` loaded:

```
mavlink_ctf.command == 400                 every arm or disarm
mavlink_ctf.param2 == 21196                the force-arm magic number
mavlink_ctf.param_id                       every parameter read or write
mavlink_ctf.is_flag == 1                   the range's flag frames
mavlink_ctf.severity <= 1                  the vehicle reporting an emergency
mavlink_ctf.sysid != 1                     anything that is not the vehicle
```

The whole attack in one filter:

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
292 12.625008  MAVLink  COMPONENT_ARM_DISARM DISARM
293 12.625149  MAVLink  ACK COMPONENT_ARM_DISARM -> ACCEPTED
344 14.886599  MAVLink  STATUSTEXT [EMERGENCY] CRASH: motors cut while airborne
```

Frames 58 and 59 are the part worth sitting with. The vehicle was asked to arm,
it refused, and it explained why in the ACK. An attacker gets the aircraft's own
safety state handed to them, for free, before touching anything.

## Capturing live traffic yourself

The recorder never needs root because it writes the pcap from inside the proxy
(see `capture/pcap.py`). If you would rather sniff the loopback interface the
normal way while you run an attack by hand:

```bash
sudo tcpdump -i lo -w live.pcap 'udp port 14550'
python ctf.py sim &
python ctf.py attack mid-air-disarm
```

Against real hardware it is the same filter on the interface facing the
aircraft, usually a WiFi link to a companion computer or a USB serial radio
bridged with `mavlink-router`.
