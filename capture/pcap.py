#!/usr/bin/env python3
"""
pcap.py -- write libpcap files without root and without tcpdump.

Capturing from an interface needs CAP_NET_RAW, which means sudo in a README, a
privileged container in CI, and a whole class of "works on my machine". This
repo never captures. The recorder in capture/record.py sits in the middle of the
link, already holding every datagram, and synthesises the frame that a sniffer
on loopback would have seen: Ethernet II + IPv4 + UDP + the MAVLink bytes,
unmodified.

The synthesis is honest about one thing and it is written down here so nobody
has to guess from the file: the recorded endpoints are the ATTACKER and the
VEHICLE, not the proxy. The proxy hop is elided, so the capture reads as a
direct GCS-to-vehicle conversation on 14550, which is what the same attack
produces on a real link. Nothing else is altered -- payload bytes, ordering and
timestamps are as they crossed the wire.

MAC addresses are fixed, locally-administered and meaningless. IPv4 header
checksums are computed correctly. The UDP checksum is written as zero, which is
legal over IPv4 and means "not computed" -- Wireshark marks it as such rather
than as wrong.
"""
from __future__ import annotations

import struct
import time
from pathlib import Path

PCAP_MAGIC = 0xA1B2C3D4
LINKTYPE_ETHERNET = 1
SNAPLEN = 65535

MAC_ATTACKER = bytes.fromhex("020000000A01")
MAC_VEHICLE = bytes.fromhex("020000000B01")
ETHERTYPE_IPV4 = 0x0800
IPPROTO_UDP = 17


def _checksum16(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _ip4(addr: str) -> bytes:
    return bytes(int(p) for p in addr.split("."))


class PcapWriter:
    """Append-only libpcap writer. One UDP datagram per record."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.fh = self.path.open("wb")
        self.fh.write(struct.pack("<IHHiIII", PCAP_MAGIC, 2, 4, 0, 0,
                                  SNAPLEN, LINKTYPE_ETHERNET))
        self.packets = 0
        self.bytes = 0

    # ---------------------------------------------------------------- frames
    @staticmethod
    def _udp_datagram(src_ip: str, src_port: int, dst_ip: str, dst_port: int,
                      payload: bytes, to_vehicle: bool) -> bytes:
        udp = struct.pack("!HHHH", src_port, dst_port, 8 + len(payload), 0)
        total_len = 20 + len(udp) + len(payload)
        ip_no_sum = struct.pack("!BBHHHBBH", 0x45, 0, total_len, 0, 0, 64,
                                IPPROTO_UDP, 0)
        ip_no_sum += _ip4(src_ip) + _ip4(dst_ip)
        checksum = _checksum16(ip_no_sum)
        ip = ip_no_sum[:10] + struct.pack("!H", checksum) + ip_no_sum[12:]
        src_mac, dst_mac = ((MAC_ATTACKER, MAC_VEHICLE) if to_vehicle
                            else (MAC_VEHICLE, MAC_ATTACKER))
        eth = dst_mac + src_mac + struct.pack("!H", ETHERTYPE_IPV4)
        return eth + ip + udp + payload

    def write_udp(self, src_ip: str, src_port: int, dst_ip: str, dst_port: int,
                  payload: bytes, to_vehicle: bool,
                  ts: float | None = None) -> None:
        frame = self._udp_datagram(src_ip, src_port, dst_ip, dst_port, payload,
                                   to_vehicle)
        ts = time.time() if ts is None else ts
        self.fh.write(struct.pack("<IIII", int(ts), int((ts % 1) * 1e6),
                                  len(frame), len(frame)))
        self.fh.write(frame)
        self.packets += 1
        self.bytes += len(payload)

    def close(self) -> None:
        self.fh.close()

    def __enter__(self) -> "PcapWriter":
        return self

    def __exit__(self, *exc) -> None:
        self.close()


# ----------------------------------------------------------------- reading
def read_udp(path: str | Path):
    """Yield (ts, src_port, dst_port, payload) from a pcap this module wrote.

    Deliberately minimal: Ethernet II + IPv4 + UDP only, no VLAN tags, no
    fragments, no IPv6. It reads the files in pcaps/ and anything tcpdump
    produced on loopback with the same stack. If you point it at a capture off
    a real radio link, expect it to skip frames it does not understand rather
    than guess at them.
    """
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError(f"{path}: too short to be a pcap")
    magic, = struct.unpack("<I", data[:4])
    if magic != PCAP_MAGIC:
        raise ValueError(f"{path}: not a little-endian microsecond pcap "
                         f"(magic {magic:#x})")
    link, = struct.unpack("<I", data[20:24])
    if link != LINKTYPE_ETHERNET:
        raise ValueError(f"{path}: linktype {link}, expected Ethernet (1)")

    off = 24
    while off + 16 <= len(data):
        ts_sec, ts_usec, incl, _orig = struct.unpack("<IIII", data[off:off + 16])
        off += 16
        frame = data[off:off + incl]
        off += incl
        if len(frame) < 14 + 20 + 8:
            continue
        if struct.unpack("!H", frame[12:14])[0] != ETHERTYPE_IPV4:
            continue
        ihl = (frame[14] & 0x0F) * 4
        if frame[14 + 9] != IPPROTO_UDP:
            continue
        udp_off = 14 + ihl
        src_port, dst_port, length, _sum = struct.unpack(
            "!HHHH", frame[udp_off:udp_off + 8])
        payload = frame[udp_off + 8:udp_off + max(8, length)]
        yield ts_sec + ts_usec / 1e6, src_port, dst_port, payload
