#!/usr/bin/env python3
"""Send the QFilter JavaScript exploit to a local or remote instance."""

from pathlib import Path
import socket
import sys


HOST = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 1337
PAYLOAD = Path(__file__).with_name("stuff").joinpath("exploit.js").read_bytes()


with socket.create_connection((HOST, PORT), timeout=10) as sock:
    sock.sendall(PAYLOAD + b"\n-- EOF --\n")
    sock.shutdown(socket.SHUT_WR)
    while True:
        data = sock.recv(65536)
        if not data:
            break
        sys.stdout.buffer.write(data)
        sys.stdout.buffer.flush()
