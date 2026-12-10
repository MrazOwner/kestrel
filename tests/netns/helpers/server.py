#!/usr/bin/env python3
"""TLS-ish server: accepts one connection, reads the stream, writes it as hex.

Usage: server.py <bind-ip> <port> <outfile>
"""

from __future__ import annotations

import socket
import sys


def main() -> int:
    bind_ip, port, outfile = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind((bind_ip, port))
    listener.listen(1)
    listener.settimeout(10)
    conn, _ = listener.accept()
    conn.settimeout(5)
    received = bytearray()
    while True:
        try:
            data = conn.recv(65536)
        except socket.timeout:
            break
        if not data:
            break
        received.extend(data)
    conn.close()
    listener.close()
    with open(outfile, "w", encoding="utf-8") as handle:
        handle.write(received.hex())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
