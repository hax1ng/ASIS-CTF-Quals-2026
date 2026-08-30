#!/usr/bin/env python3
"""Revenant Buddy solve script.

Builds a tiny VM program that "launders" the protected capability register
(r7) through opcode 0xD9 (which the verifier mislabels as an ordinary value),
computes mix(capability) with opcode 0x8D, launders that too, then passes the
0x9E capability check and halts (0xDC) to receive the flag.

The decoded VM words are re-encoded through the worker's reversible
obfuscation layer using the two tables embedded in the supplied
`revenant-worker` binary (offsets 0x93A60 and 0x93B60 for this build).
"""

import socket
import sys
from pathlib import Path

HOST = "REDACTED"  # challenge host:port
PORT = 0           # challenge host:port


def ror32(value, count):
    return ((value >> count) | (value << (32 - count))) & 0xFFFFFFFF


def build_payload():
    worker_path = Path("revenant-worker")
    if not worker_path.exists():
        worker_path = Path("challenge/Revenant-Buddy/revenant-worker")
    binary = worker_path.read_bytes()

    decoded_words = [
        0xEFC6AB35,  # program marker
        0x000239D9,  # D9: r1 = 2*r0 ^ r7        -> capability (verifier: ordinary)
        0x00003A8D,  # 8D: r2 = mix(r7)
        0x000213D9,  # D9: r3 = 2*r0 ^ r2        -> mix(capability) (verifier: ordinary)
        0x0000199E,  # 9E: check r1 == cap and r3 == mix(cap)
        0x000000DC,  # DC: halt
    ]

    payload = bytearray()
    for i, word in enumerate(decoded_words):
        # These three counters start at 3, 17, and 91, then advance by
        # 47, 29, and 11 respectively for every word.
        a = (3 + 47 * i) & 0xFF
        b = (17 + 29 * i) & 0xFF
        c = (91 + 11 * i) & 0xFF

        mask = (
            (binary[0x93A60 + b] << 24)
            | (binary[0x93A60 + a] << 11)
            | binary[0x93A60 + c]
        )

        table_word = int.from_bytes(
            binary[0x93B60 + 4 * i : 0x93B64 + 4 * i], "little"
        )

        raw = ror32(word ^ 0x7824F328, (i % 29) + 1)
        raw ^= mask ^ table_word
        payload += raw.to_bytes(4, "little")

    return payload.hex()


def main():
    host = sys.argv[1] if len(sys.argv) > 1 else HOST
    port = int(sys.argv[2]) if len(sys.argv) > 2 else PORT
    payload = build_payload()
    print("[+] payload:", payload)

    with socket.create_connection((host, port), timeout=10) as sock:
        sock.settimeout(5)
        try:
            print(sock.recv(4096).decode(errors="replace"), end="")
        except (TimeoutError, socket.timeout):
            pass

        sock.sendall(("RUN " + payload + "\n").encode())

        while True:
            try:
                data = sock.recv(4096)
            except socket.timeout:
                break
            if not data:
                break
            print(data.decode(errors="replace"), end="")


if __name__ == "__main__":
    main()
