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


def main() -> int:
    work = pathlib.Path(sys.argv[1])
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

    log = (work / "daemon.log").read_text(encoding="utf-8")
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
