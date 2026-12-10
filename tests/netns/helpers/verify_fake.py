#!/usr/bin/env python3
"""Verifies the fake-not-delivered topology results.

Usage: verify_fake.py <work-dir>
"""

from __future__ import annotations

import json
import pathlib
import sys


def load_json(path: pathlib.Path) -> list[dict]:
    return json.loads(path.read_text(encoding="utf-8"))


def parse_client_hello_sni(payload: bytes) -> str | None:
    """Minimal TLS ClientHello parser: returns the SNI or None."""
    if len(payload) < 9 or payload[0] != 0x16:
        return None
    record_len = int.from_bytes(payload[3:5], "big")
    if len(payload) < 5 + record_len or payload[5] != 1:
        return None
    body = payload[9 : 5 + record_len]
    if len(body) < 2 + 32 + 1:
        return None
    offset = 2 + 32
    session_len = body[offset]
    offset += 1 + session_len
    if offset + 2 > len(body):
        return None
    cipher_len = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2 + cipher_len
    if offset + 1 > len(body):
        return None
    offset += 1 + body[offset]
    if offset + 2 > len(body):
        return None
    extensions_len = int.from_bytes(body[offset : offset + 2], "big")
    offset += 2
    end = min(offset + extensions_len, len(body))
    while offset + 4 <= end:
        ext_type = int.from_bytes(body[offset : offset + 2], "big")
        ext_len = int.from_bytes(body[offset + 2 : offset + 4], "big")
        offset += 4
        if offset + ext_len > end:
            return None
        if ext_type == 0 and ext_len >= 5:
            name_len = int.from_bytes(body[offset + 3 : offset + 5], "big")
            name = body[offset + 5 : offset + 5 + name_len]
            return name.decode("ascii", "replace")
        offset += ext_len
    return None


def main() -> int:
    work = pathlib.Path(sys.argv[1])
    expected_fake_sni = sys.argv[2] if len(sys.argv) > 2 else None
    errors: list[str] = []

    client_capture = load_json(work / "client-capture.json")
    server_capture = load_json(work / "server-capture.json")

    fake_records = [
        record for record in client_capture if record["tls"] and not record["checksum_ok"]
    ]
    if not fake_records:
        errors.append("no fake packet (broken-checksum TLS data) captured on the client side")
    else:
        if not all(record["ttl"] == 1 for record in fake_records):
            errors.append("fake packets do not carry the configured TTL=1")
        if not all(record["payload_len"] > 0 for record in fake_records):
            errors.append("fake packets carry no payload")

    split_segments = [record for record in client_capture if record["checksum_ok"]]
    if len(split_segments) < 2:
        errors.append(f"expected 2+ valid split segments, saw {len(split_segments)}")
    if split_segments and min(record["ttl"] for record in split_segments) <= 1:
        errors.append("real split segments must keep the original TTL")

    log = (work / "daemon.log").read_text(encoding="utf-8")
    log_preview = log
    if expected_fake_sni is not None:
        fake_snis = [
            parse_client_hello_sni(bytes.fromhex(record["payload_hex"]))
            for record in fake_records
        ]
        if expected_fake_sni not in fake_snis:
            errors.append(
                f"fake ClientHello SNI is {fake_snis}, expected '{expected_fake_sni}'"
            )
        if "real-ch" not in log_preview:
            errors.append("daemon log has no real-ch fake layer")

    leaked = [record for record in server_capture if record["tls"] and not record["checksum_ok"]]
    if leaked:
        errors.append(f"fake reached the server side: {len(leaked)} broken-checksum packets")

    sent = (work / "client-sent.hex").read_text(encoding="utf-8").strip()
    received = (work / "server-received.hex").read_text(encoding="utf-8").strip()
    if sent != received:
        errors.append(
            f"server stream mismatch: sent {len(sent) // 2} bytes, received {len(received) // 2}"
        )
    split_bytes = sum(record["payload_len"] for record in split_segments)
    if split_bytes != len(sent) // 2:
        errors.append(f"split segments cover {split_bytes} bytes, hello is {len(sent) // 2}")

    for needle in (
        "fakes_armed=1",
        "fake_leaks=0",
        "split plan executed",
        "fake approved",
        "ttl=1",
        "shield_drops=",
    ):
        if needle not in log:
            errors.append(f"missing in daemon log: {needle}")

    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        print("--- client capture:", client_capture)
        print("--- server capture:", server_capture)
        return 1

    print(
        f"PASS: fake seen client-side (ttl=1, {len(fake_records)} packet(s)), "
        f"not on the server side; {len(split_segments)} split segments delivered; "
        f"server received {len(received) // 2} bytes"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
