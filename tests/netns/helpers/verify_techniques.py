#!/usr/bin/env python3
"""Verifies the stage-3 techniques against one loopback run.

Usage: verify_techniques.py <work-dir> <mode>
Modes: tlsrec | oob | fake
"""

from __future__ import annotations

import json
import pathlib
import sys


def records(data: bytes) -> list[bytes]:
    result = []
    offset = 0
    while offset + 5 <= len(data):
        length = int.from_bytes(data[offset + 3 : offset + 5], "big")
        if offset + 5 + length > len(data):
            break
        result.append(data[offset + 5 : offset + 5 + length])
        offset += 5 + length
    return result


def main() -> int:
    work = pathlib.Path(sys.argv[1])
    mode = sys.argv[2]
    errors: list[str] = []

    sent = bytes.fromhex((work / "client-sent.hex").read_text().strip())
    received = bytes.fromhex((work / "server-received.hex").read_text().strip())

    if mode == "tlsrec":
        # On-path tlsrec splits the ClientHello into two TLS records (+5 bytes).
        # The server must receive exactly that rewritten stream. In a user
        # namespace the kernel refuses NFQUEUE packet replacement, so client
        # completion is not asserted here; the real-host path is covered by the
        # seq/ack translation unit tests.
        sent_records = records(sent)
        wire_records = records(received)
        if len(sent_records) != 1 or len(wire_records) != 2:
            errors.append("tlsrec must produce two TLS records on the server side")
        elif wire_records[0] + wire_records[1] != sent_records[0]:
            errors.append("tlsrec record payloads do not reassemble to the ClientHello")
        elif len(received) != len(sent) + 5:
            errors.append("tlsrec wire stream must be exactly 5 bytes longer")
    elif mode == "oob":
        if received != sent:
            errors.append("server stream differs from the sent ClientHello")
    elif mode == "fake":
        if received != sent:
            errors.append("server stream differs from the sent ClientHello")
        capture = json.loads((work / "client-capture.json").read_text())
        fakes = [r for r in capture if r["tls"] and not r["checksum_ok"]]
        if not fakes:
            errors.append("no fake packet captured on the client side")
        else:
            fake = fakes[0]
            if fake["flags"] & 0x10:
                errors.append("datanoack fake still carries the ACK flag")
            if not fake["has_ts"]:
                errors.append("ts fake has no TCP timestamp option")
    else:
        errors.append(f"unknown mode {mode}")

    if errors:
        for error in errors:
            print(f"FAIL: {error}")
        return 1
    print(f"PASS: {mode} (" + str(len(received)) + " bytes on the server side)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
