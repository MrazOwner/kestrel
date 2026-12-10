#!/usr/bin/env python3
"""Sends one UDP datagram with a fixed payload (hex) and exits.

Usage: udp_client.py <ip> <port> <hex-payload>
"""

import socket
import sys


def main() -> int:
    host, port, payload = sys.argv[1], int(sys.argv[2]), bytes.fromhex(sys.argv[3])
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.sendto(payload, (host, port))
    sock.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
