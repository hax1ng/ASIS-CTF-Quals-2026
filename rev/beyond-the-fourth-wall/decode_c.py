#!/usr/bin/env python3
"""
Beyond the Fourth Wall -- decode the payload hidden in scouting_report.c.

Each non-blank statement line encodes one byte in three fields:
  indent (0-7)          -> low 3 bits
  count of 'w' (1-8)    -> next 3 bits ((n_w-1)<<3)
  comment 'x' count     -> top 2 bits (3,7,11,15 -> 0,1,2,3)
Blank lines separate 32-byte groups. The first group is the outer header;
subsequent groups form the payload (final 16-byte trailer is a checksum).
"""
import re, struct

groups = [[]]
with open("scouting_report.c") as f:
    for line in f:
        raw = line.rstrip("\n")
        if raw.startswith("void survey") or raw.strip() in ("{", "}"):
            continue
        if not raw.strip():
            groups.append([])
            continue
        m = re.match(r"^(\s*)\(void\)\(([^)]*)\);(/\*x+\*/)$", raw)
        indent = len(m.group(1))
        nw = m.group(2).count("w")
        nx = m.group(3).count("x")
        groups[-1].append(indent | ((nw - 1) << 3) | (((nx - 3) // 4) << 6))

groups = [g for g in groups if g]
outer = bytes(groups[0])
plen = struct.unpack_from("<I", outer, 8)[0]

payload = bytearray()
for g in groups[1:]:
    if len(payload) >= plen:
        break
    payload.extend(bytes(g[: plen - len(payload)]))

open("payload.bin", "wb").write(payload)
print("outer magic:", hex(struct.unpack_from("<I", outer, 0)[0]))
print("payload length:", plen, "recovered:", len(payload))
