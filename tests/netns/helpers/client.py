#!/usr/bin/env python3
"""TLS-ish client: sends one ClientHello with a given SNI and exits.

Usage: client.py <server-ip> <port> <sni> <sent-outfile>
"""

from __future__ import annotations

import socket
import struct
import sys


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


def main() -> int:
    server_ip, port, sni, outfile = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
    hello = client_hello(sni)
    client = socket.socket()
    client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    client.connect((server_ip, port))
    client.sendall(hello)
    client.close()
    with open(outfile, "w", encoding="utf-8") as handle:
        handle.write(hello.hex())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
