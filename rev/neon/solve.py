#!/usr/bin/env python3
# NEON RE:GENESIS // 07  -- offline flag recovery
#
# Key finding: the HKDF key that decrypts the TLC2ENC payload depends ONLY on
#   * fixed constants embedded in the binary
#   * the checked midpoint aggregate constants
#   * SHA256 over raw replay bytes [0xc:0x2c] == the FIRST 16 action records
# The first 16 actions are pinned by the action-hash (unique preimage):
FIRST16 = [4, 8, 5, 1, 2, 9, 7, 4, 4, 2, 10, 4, 5, 2, 6, 4]

import hashlib, struct
from Crypto.Cipher import AES

data = open("extracted2/app/last-cartridge.inner", "rb").read()
BASE = 0x100000
def at(va, n):
    off = va - BASE
    return data[off:off+n]
def xorb(a, b):
    return bytes(x ^ y for x, y in zip(a, b))

# ---- raw replay bytes [0xc:0x2c] = 16 records (action, item) ----
rawrec = bytearray()
for a in FIRST16:
    item = (a - 7) if a in (8, 9, 10) else 0
    rawrec += bytes([a, item])
assert len(rawrec) == 32
print("records[0:16] raw:", rawrec.hex())

b440 = at(0x11b440, 8)   # (1,6)
b448 = at(0x11b448, 8)   # (4,1)

# ---- SHA256 input buffer (0x38 bytes) ----
sha_in = b"R7P1" + bytes(rawrec) + struct.pack("<I", 0x10) + b440 + b448
assert len(sha_in) == 0x38, hex(len(sha_in))
sha = hashlib.sha256(sha_in).digest()
print("sha256(replay-head):", sha.hex())

# ---- constant pieces from FUN_0011aa1c (XOR-obfuscated) ----
salt = xorb(at(0x121184, 32), at(0x1211a4, 32))
info = xorb(at(0x1211e0, 28), at(0x1211c4, 28))
roomdig = xorb(at(0x121214, 24), at(0x1211fc, 24))     # struct[0x7c:0x94]
tail = xorb(at(0x12124c, 32), at(0x12122c, 32))        # struct[0x94:0xb4]
print("salt:", salt.hex())
print("info:", info.hex())
print("roomdig:", roomdig.hex())
print("tail:", tail.hex())

# ---- midpoint aggregate constants (checked in verifier) ----
mid = struct.pack("<Q", 0x0000edd900b957bc) \
    + struct.pack("<Q", 0x00f3098000a55bab) \
    + struct.pack("<Q", 0x00f3098000000010) \
    + struct.pack("<Q", 0x0000001000000061)

# ---- key material (0x90 bytes) ----
km = b"R7K3" + struct.pack("<I", 2) + mid + b440 + b448 + roomdig + sha + tail
assert len(km) == 0x90, hex(len(km))
print("key_material:", km.hex())

# ---- HKDF-SHA256 ----
def hkdf(salt, ikm, info, length):
    prk = hashlib.pmac if False else None
    import hmac
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    okm = b""; t = b""; i = 1
    while len(okm) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        okm += t; i += 1
    return okm[:length]

key = hkdf(salt, km, info, 32)
print("HKDF key:", key.hex())

# ---- AES-256-GCM decrypt of the TLC2ENC payload ----
cipher = at(0x11ea78, 0x26d0)
nonce = at(0x121148, 12)
tag = at(0x121154, 16)
aad = at(0x121164, 32)

aes = AES.new(key, AES.MODE_GCM, nonce=nonce)
aes.update(aad)
try:
    pt = aes.decrypt_and_verify(cipher, tag)
    print("\n*** GCM TAG VERIFIED -- KEY CORRECT ***")
    open("payload.bin", "wb").write(pt)
    # sha256 of plaintext must match embedded digest at struct[0xb4:0xd4]
    emb = xorb(at(0x12128c, 32), at(0x12126c, 32))
    print("payload sha256:", hashlib.sha256(pt).hexdigest())
    print("embedded  sha256:", emb.hex())
    import re
    for m in re.findall(rb"ASIS\{[^}]*\}", pt):
        print("FLAG:", m.decode())
    print("payload[:64]:", pt[:64].hex())
except ValueError as e:
    print("\nTAG FAILED:", e)
