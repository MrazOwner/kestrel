#!/usr/bin/env python3
"""Test-only QUIC server endpoint: logs every received UDP datagram."""
import signal
import socket
import sys
import time

path = sys.argv[1] if len(sys.argv) > 1 else "/tmp/quic_sink.log"
port = int(sys.argv[2]) if len(sys.argv) > 2 else 443
stop = False


def _stop(_signum, _frame):
    global stop
    stop = True


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", port))
sock.settimeout(0.2)
with open(path, "a", encoding="ascii") as log:
    log.write("sink ready\n")
    log.flush()
    while not stop:
        try:
            data, addr = sock.recvfrom(65535)
        except socket.timeout:
            continue
        log.write(f"recv size={len(data)} from={addr[0]}:{addr[1]}\n")
        log.flush()
    log.write("sink stop\n")
sock.close()
