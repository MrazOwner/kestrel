#!/usr/bin/env python3
"""Captures TCP data packets on an interface and writes a JSON summary.

Usage: capture.py <iface> <dport> <outfile> <duration-seconds>
"""

from __future__ import annotations

import json
import socket
import struct
import sys
import time

ETH_P_ALL = 0x0003


def tcp_checksum_ok(frame: bytes, ip_offset: int, ihl: int, total: int) -> bool:
    tcp = ip_offset + ihl
    tcphl = (frame[tcp + 12] >> 4) * 4
    segment = bytearray(frame[tcp : ip_offset + total])
    if len(segment) < 20:
        return False
    stored = (segment[16] << 8) | segment[17]
    segment[16:18] = b"\x00\x00"
    pseudo = frame[ip_offset + 12 : ip_offset + 20]
    pseudo += bytes([0, 6, (len(segment) >> 8) & 0xFF, len(segment) & 0xFF])
    data = pseudo + bytes(segment)
    if len(data) % 2:
        data += b"\x00"
    total_sum = 0
    for i in range(0, len(data), 2):
        total_sum += int.from_bytes(data[i : i + 2], "big")
    while total_sum >> 16:
        total_sum = (total_sum & 0xFFFF) + (total_sum >> 16)
    return ((~total_sum) & 0xFFFF) == stored


def main() -> int:
    iface, dport, outfile, duration = sys.argv[1], int(sys.argv[2]), sys.argv[3], float(sys.argv[4])

    records = []
    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
    sock.bind((iface, 0))
    sock.settimeout(0.2)
    deadline = time.time() + duration
    while time.time() < deadline:
        try:
            frame = sock.recv(65535)
        except socket.timeout:
            continue
        offset = 14 if len(frame) >= 14 and frame[12:14] == b"\x08\x00" else 0
        if len(frame) < offset + 20 or (frame[offset] >> 4) != 4:
            continue
        if frame[offset + 9] != 6:
            continue
        ihl = (frame[offset] & 0x0F) * 4
        total = (frame[offset + 2] << 8) | frame[offset + 3]
        tcp = offset + ihl
        if len(frame) < tcp + 20 or tcp + 12 >= len(frame):
            continue
        sport = (frame[tcp] << 8) | frame[tcp + 1]
        dst_port = (frame[tcp + 2] << 8) | frame[tcp + 3]
        if dst_port != dport:
            continue
        tcphl = (frame[tcp + 12] >> 4) * 4
        has_ts = False
        option = 20
        while option + 1 < tcphl:
            kind = frame[tcp + option]
            if kind == 0:
                break
            if kind == 1:
                option += 1
                continue
            length = frame[tcp + option + 1]
            if length < 2 or option + length > tcphl:
                break
            if kind == 8 and length == 10:
                has_ts = True
            option += length
        payload = frame[tcp + tcphl : offset + total]
        if not payload:
            continue
        records.append(
            {
                "seq": struct.unpack("!I", frame[tcp + 4 : tcp + 8])[0],
                "sport": sport,
                "ttl": frame[offset + 8],
                "flags": frame[tcp + 13],
                "ack": struct.unpack("!I", frame[tcp + 8 : tcp + 12])[0],
                "has_ts": has_ts,
                "payload_len": len(payload),
                "tls": payload[:3].startswith(b"\x16\x03"),
                "payload_hex": payload[:256].hex(),
                "checksum_ok": tcp_checksum_ok(frame, offset, ihl, total),
            }
        )
    sock.close()
    with open(outfile, "w", encoding="utf-8") as handle:
        json.dump(records, handle)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
