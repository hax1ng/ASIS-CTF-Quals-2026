#!/usr/bin/env python3
"""Solve the ASIS CTF Quals 2026 crypto challenge Pancake.

The two constants below are the results of the challenge's two 32-bit searches:

* SEED hashes to the public SHA-256 seed hint.
* ALT collides with public n2 after the challenge truncates 32 output bits.

Once k1 is known, ALT opens the sealed known-plaintext ticket.  Its AES-GCM
encryption reused the flag encryption's key and nonce, so XORing the two
ciphertexts recovers the flag.
"""

from __future__ import annotations

import argparse
import json
from hashlib import sha256
from pathlib import Path

from Crypto.Cipher import AES


SEED = 0x22C4D3EF
ALT = 0xA5720DC7719F529E8E9CB565


def xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def block(n: int, suffix: int = 0, drop: int = 32) -> bytes:
    return ((n << drop) | suffix).to_bytes(16, "big")


def solve(path: Path, seed: int = SEED, alt: int = ALT) -> bytes:
    public = json.loads(path.read_text())
    drop = int(public["d"])
    width = (128 - drop + 7) // 8
    n1, n2 = (int(x, 16) for x in public["n"])

    seed_bytes = seed.to_bytes(4, "big")
    expected_hint = sha256(b"K1-SEED-HINT" + seed_bytes).hexdigest()
    if expected_hint != public["a"]:
        raise ValueError("the supplied 32-bit seed does not match public hint a")

    k1 = sha256(b"K1-SEED" + seed_bytes).digest()

    # Check the truncated-AES collision used by diffuse_state().
    ecb = AES.new(k1, AES.MODE_ECB)
    upper_alt = int.from_bytes(ecb.encrypt(block(alt, drop=drop)), "big") >> drop
    upper_n2 = int.from_bytes(ecb.encrypt(block(n2, drop=drop)), "big") >> drop
    if alt == n2 or upper_alt != upper_n2:
        raise ValueError("the supplied alternate nonce is not a valid collision")

    # The ticket key includes the colliding nonce, so it can now be reproduced.
    ticket_key = sha256(
        b"SEALED-TICKET-KEY"
        + k1
        + n1.to_bytes(width, "big")
        + alt.to_bytes(width, "big")
    ).digest()[:16]
    ticket_nonce = sha256(b"SEALED-TICKET-IV" + ticket_key).digest()[:12]
    ticket_cipher = AES.new(ticket_key, AES.MODE_GCM, nonce=ticket_nonce, mac_len=16)
    ticket_plaintext = ticket_cipher.decrypt_and_verify(
        bytes.fromhex(public["z"]["c"]), bytes.fromhex(public["z"]["t"])
    )
    ticket = json.loads(ticket_plaintext)

    if [int(x, 16) for x in ticket["n"]] != [n1, alt]:
        raise ValueError("ticket nonce metadata is inconsistent")

    known_plaintext = bytes.fromhex(public["m"])
    known_ciphertext = bytes.fromhex(ticket["x"]["c"])
    keystream = xor_bytes(known_ciphertext, known_plaintext)
    flag_ciphertext = bytes.fromhex(public["y"]["c"])
    if len(keystream) < len(flag_ciphertext):
        raise ValueError("known-plaintext sample is too short for the flag")

    return xor_bytes(flag_ciphertext, keystream)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "challenge",
        nargs="?",
        type=Path,
        default=Path("src/challenge.json"),
    )
    parser.add_argument("--seed", type=lambda x: int(x, 0), default=SEED)
    parser.add_argument("--alt", type=lambda x: int(x, 0), default=ALT)
    args = parser.parse_args()

    flag = solve(args.challenge, args.seed, args.alt)
    print(flag.decode())


if __name__ == "__main__":
    main()
