#!/usr/bin/env python3
"""Receives one UDP datagram (timeout 3s) and writes it as hex.

Usage: udp_server.py <bind-ip> <port> <outfile>
"""

import socket
import sys


def main() -> int:
    host, port, outfile = sys.argv[1], int(sys.argv[2]), sys.argv[3]
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    sock.settimeout(3.0)
    received = b""
    try:
        received, _ = sock.recvfrom(65535)
    except TimeoutError:
        received = b""
    sock.close()
    with open(outfile, "w", encoding="utf-8") as handle:
        handle.write(received.hex())
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
