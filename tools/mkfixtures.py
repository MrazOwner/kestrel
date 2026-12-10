#!/usr/bin/env python3
"""Generates deterministic packet fixtures for the golden tests.

Fixtures are plain-text hex dumps so they can be reviewed and diffed like code.
Run from the repository root: `python3 tools/mkfixtures.py`.
"""

from __future__ import annotations

import pathlib
import struct

CASES_DIR = pathlib.Path("tests/golden/cases")


def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += int.from_bytes(data[i : i + 2], "big")
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ipv4_header(src: bytes, dst: bytes, proto: int, payload_len: int, ttl: int, ident: int) -> bytes:
    total_length = 20 + payload_len
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_length,
        ident,
        0x4000,
        ttl,
        proto,
        0,
        src,
        dst,
    )
    value = checksum(header)
    header = header[:10] + struct.pack("!H", value) + header[12:]
    return header


def ipv6_header(src: bytes, dst: bytes, proto: int, payload_len: int, hop: int) -> bytes:
    return struct.pack("!IHBB16s16s", 0x60000000, payload_len, proto, hop, src, dst)


def tcp_segment(
    src: bytes,
    dst: bytes,
    sport: int,
    dport: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    options: bytes = b"",
) -> bytes:
    if len(options) % 4:
        options += b"\x00" * (4 - len(options) % 4)
    data_offset = (20 + len(options)) // 4
    header = struct.pack(
        "!HHIIBBHHH",
        sport,
        dport,
        seq,
        ack,
        data_offset << 4,
        flags,
        65535,
        0,
        0,
    )
    segment = header + options + payload
    pseudo = src + dst + struct.pack("!BBH", 0, 6, len(segment))
    value = checksum(pseudo + segment)
    return segment[:16] + struct.pack("!H", value) + segment[18:]


def udp_datagram(
    src: bytes, dst: bytes, sport: int, dport: int, payload: bytes
) -> bytes:
    length = 8 + len(payload)
    header = struct.pack("!HHHH", sport, dport, length, 0)
    segment = header + payload
    pseudo = src + dst + struct.pack("!BBH", 0, 17, len(segment))
    value = checksum(pseudo + segment)
    if value == 0:
        value = 0xFFFF
    return segment[:6] + struct.pack("!H", value) + segment[8:]


def client_hello(server_name: str) -> bytes:
    name = server_name.encode()
    sni_list = b"\x00" + struct.pack("!H", len(name)) + name
    extensions = struct.pack("!HH", 0, len(sni_list) + 2) + struct.pack("!H", len(sni_list)) + sni_list
    body = b"\x03\x03" + b"\x5a" * 32 + b"\x00"
    body += struct.pack("!H", 4) + b"\x13\x01\x13\x02"
    body += b"\x01\x00"
    body += struct.pack("!H", len(extensions)) + extensions
    handshake = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def hexdump(data: bytes) -> str:
    return " ".join(f"{byte:02x}" for byte in data)


def write_case(name: str, action: str, packet: bytes, expectations: dict[str, str]) -> None:
    CASES_DIR.mkdir(parents=True, exist_ok=True)
    lines = [f"name: {name}", f"action: {action}", f"packet: {hexdump(packet)}"]
    lines.extend(f"expect: {key}={value}" for key, value in expectations.items())
    (CASES_DIR / f"{name}.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def main() -> int:
    src4 = bytes([10, 0, 0, 1])
    dst4 = bytes([10, 0, 0, 2])
    src6 = bytes.fromhex("20010db8000000000000000000000001")
    dst6 = bytes.fromhex("20010db8000000000000000000000002")

    # 1. IPv4 TCP SYN.
    tcp = tcp_segment(src4, dst4, 40000, 443, 1000, 0, 0x02, b"")
    write_case(
        "ipv4_tcp_syn",
        "parse",
        ipv4_header(src4, dst4, 6, len(tcp), 64, 1) + tcp,
        {"version": "v4", "proto": "tcp", "ttl": "64", "payload_len": "0"},
    )

    # 2. IPv4 TCP with MSS option and TLS-ClientHello-sized payload.
    payload = bytes((i * 7 + 1) & 0xFF for i in range(64))
    options = struct.pack("!BBH", 2, 4, 1460)
    tcp = tcp_segment(src4, dst4, 51000, 443, 1001, 500, 0x18, payload, options)
    write_case(
        "ipv4_tcp_with_payload",
        "parse",
        ipv4_header(src4, dst4, 6, len(tcp), 64, 2) + tcp,
        {"version": "v4", "proto": "tcp", "payload_len": "64"},
    )

    # 3. IPv6 TCP SYN.
    tcp = tcp_segment(src6, dst6, 40000, 443, 1000, 0, 0x02, b"")
    write_case(
        "ipv6_tcp_syn",
        "parse",
        ipv6_header(src6, dst6, 6, len(tcp), 64) + tcp,
        {"version": "v6", "proto": "tcp", "ttl": "64", "payload_len": "0"},
    )

    # 4. IPv4 UDP with a DNS-sized payload.
    dns_payload = bytes([0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
    udp = udp_datagram(src4, bytes([8, 8, 8, 8]), 53000, 53, dns_payload)
    write_case(
        "ipv4_udp_dns",
        "parse",
        ipv4_header(src4, bytes([8, 8, 8, 8]), 17, len(udp), 64, 3) + udp,
        {"version": "v4", "proto": "udp", "payload_len": str(len(dns_payload))},
    )

    # 5. IPv4 TCP carrying a real ClientHello; the golden runner parses L7.
    hello = client_hello("golden.example")
    tcp = tcp_segment(src4, dst4, 51000, 443, 2000, 1, 0x18, hello)
    write_case(
        "ipv4_tcp_tls_clienthello",
        "tls",
        ipv4_header(src4, dst4, 6, len(tcp), 64, 10) + tcp,
        {"sni": "golden.example", "tls_status": "ok"},
    )

    # 6. Malformed: total length far beyond the buffer.
    tcp = tcp_segment(src4, dst4, 40000, 443, 1000, 0, 0x02, b"")
    broken = bytearray(ipv4_header(src4, dst4, 6, len(tcp), 64, 4) + tcp)
    broken[2:4] = struct.pack("!H", 1000)
    write_case("malformed_total_length", "parse", bytes(broken), {"expect_error": "1"})

    # 7. Malformed: header length below the minimum.
    tcp = tcp_segment(src4, dst4, 40000, 443, 1000, 0, 0x02, b"")
    broken = bytearray(ipv4_header(src4, dst4, 6, len(tcp), 64, 5) + tcp)
    broken[0] = 0x42
    write_case("malformed_header_length", "parse", bytes(broken), {"expect_error": "1"})

    print(f"fixtures written to {CASES_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
