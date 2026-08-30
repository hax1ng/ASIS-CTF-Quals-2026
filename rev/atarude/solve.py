#!/usr/bin/env python3
import os, subprocess, sys

FIRST = [('b6c4c0805339b3d2ef746ca4e5fae825', '5126acc2aa65eaa23a6ff77a7380bf30'), ('a661a4b5443616edbbfec35931cf243c', '8dbe4a1a5bfabb3474d328a2e3850cc4'), ('c1401a0a51b8319943524187d39a3633', '7f079af6d171ac0769e5ec214baeae1a'), ('3e15b5d4529b1dbed0c7336ad0db50cd', 'a1dddfd4cac3a23930d86f206449986e'), ('2b79194b075b6183f64a7c890b0c5f57', '735c0bbd6162cc206d4fd1cb10671377'), ('9a3287c82c31de8666d2c05dd8a33502', '326e4edc5b36841fbddf175b9ff1aba8')]
TAIL = ['603e379d24d8d4c2c17ec89fe3e18246d3b9cdfbda2d366c03f2275738f067caa20f36d85d50c823aba59c2e91386a2d990a74153a91e12a72dcea621750bafc5a9b47ba7c9809ed665722c57fe16a551dd6b6bf007f7e57ccc4c2ee64f1a1d95af0c7c70e48bbcfd6d1c3590c9d2f7cf9f109d0078ed97b9e38c6f5e784dd5d21850c26f6e0ba975db672972b6dec8d', '3a4a7b717ec1cc3ea48b8aa9ff5170be57bc3e88e6aec4667947507400ef182ee783b1871aa4027d4843f86e5391e32e11edac4d430fe5d6a454b3fee27a102c6f3e80745a5f03b7420dc7fb22ac8c2b948a90d25795fb24a24f2f255db0e9364c54cfb0c47593ead35271807865f788db8b52d1ac64e96e76aa051f51691e9733a9e2bf2b1201113e849c3d3a94ed13', '65de606cac9ec4ff4366b7008f8a41ff90388c09ea10bd000fe6270c3b336b000557f1c304bf83b7cfd0d1c8ab9755d6ff1cc01a8cc2b2ca1d84fc99bcb41be2d73af3f4fbdd42463d6ecbd9cd1794b4868f784b3ec71801a1edb2756b670af3e0774a5b14234da9deaf9db033cdc023d1cf7e189b36883adccaf8c7b6c8a4581b24e1162b6508118d47303d2b1d1e91', 'a6c513a3bcd6e8ea51ee86daec17095761ad16fd5293dab1ec353a38ff73746586dfe661d322f651c158cf0c42e78b8687686d47af01d1ab9df4157dec45b5019b9e6536625098ef3a628e8cf679268b9c8a031ae9ec543d7e9e0e3e78669f046f257b763b4670e61dcc701852eb624b1c40224362d9cd33dd01c1e77536ff8e13edaa4442d42add3c54122c6fd1db6c', 'c565dcba7b8cb3535a8fd4ec9110cc2bc18843f3d99eb659aa9228d9d72c9aa37e19488230f8c4242cfe51955a368c3872490270f4bd913d49d2763b2c11b179ce57ba30ad3f9b01ae2639a20efbf7a933ff09f1e0fedb2f610af260a200d50e41cb78c2a51cb8c4784b3f0deef650fb19239974fa294d0be67cbb934abdfcd7ad73026ac5fb6597ab2bcacdcc388069', '7c5aab71504df30175b52c17892dafa7f154195667276248868a743fd8eba6903bef917342cc3bcb80ce4e0165577d35e4dfb17e9510064408b9ebe0edc9a4448d5850e9617e5191071c637dcadd30b872e2a6554a9c2f3c4af4832fd8db60951d62ab34c8fc6e378330db728a69dbfde0786039b85f350fed5cb1b78d5620e42285a8371fdcc56c8e7e6b165267473a']
MASKS = [224, 416, 704, 864, 672, 832]

def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else './Atarude'
    p = subprocess.Popen([binary], stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

    def recv_prompt():
        out = b''
        while not out.endswith(b'> '):
            chunk = os.read(p.stdout.fileno(), 4096)
            if not chunk:
                break
            out += chunk
        return out[:-2] if out.endswith(b'> ') else out

    def send(line):
        p.stdin.write(line.encode() + b'\n')
        p.stdin.flush()
        return recv_prompt()

    assert recv_prompt() == b''
    for lane, mask in enumerate(MASKS):
        cts = []
        for q in range(2):
            msg = FIRST[lane][q] + TAIL[lane]
            out = send(f'e {lane} {msg}').strip()
            if out == b'no':
                raise RuntimeError(f'oracle rejected lane {lane}, query {q}')
            cts.append(bytes.fromhex(out.decode()))

        forged = b''.join(
            cts[(mask >> block) & 1][16*block:16*(block+1)]
            for block in range(11)
        )
        out = send(f's {lane} {forged.hex()}').strip()
        print(out.decode())
        if lane != 5 and out != b'ok':
            raise RuntimeError(f'forge rejected in lane {lane}')
    p.kill()

if __name__ == '__main__':
    main()
