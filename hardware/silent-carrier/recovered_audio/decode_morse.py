#!/usr/bin/env python3
"""Decode the 1 kHz CW message in the three recovered MD380 audio files."""
from pathlib import Path
import numpy as np
from scipy.io import wavfile
from scipy.ndimage import binary_closing, binary_opening

MORSE = {
    '.-':'A','-...':'B','-.-.':'C','-..':'D','.':'E','..-.':'F','--.':'G',
    '....':'H','..':'I','.---':'J','-.-':'K','.-..':'L','--':'M','-.':'N',
    '---':'O','.--.':'P','--.-':'Q','.-.':'R','...':'S','-':'T','...-':'V',
    '.--':'W','-..-':'X','-.--':'Y','--..':'Z','-----':'0','.----':'1',
    '..---':'2','...--':'3','....-':'4','.....':'5','-....':'6','--...':'7',
    '---..':'8','----.':'9'
}

def decode(path):
    sr, x = wavfile.read(path)
    n = sr // 50                  # 20 ms per AMBE frame
    x = x[:len(x)//n*n].reshape(-1, n).astype(float)
    osc = np.exp(-2j*np.pi*1000*np.arange(n)/sr)
    tone = abs(x @ osc) / (n/2) > 300
    tone = binary_closing(tone, np.ones(2))
    tone = binary_opening(tone, np.ones(2))
    d = np.diff(np.r_[0, tone, 0].astype(int))
    starts, ends = np.where(d == 1)[0], np.where(d == -1)[0]
    symbols = ['-' if e-s >= 7 else '.' for s,e in zip(starts,ends)]
    out=[]; current=''
    for i,sym in enumerate(symbols):
        current += sym
        if i == len(symbols)-1 or starts[i+1]-ends[i] >= 20: # >=400ms
            out.append(MORSE[current])
            if i != len(symbols)-1 and starts[i+1]-ends[i] >= 75: # >=1.5s
                out.append(' ')
            current=''
    return ''.join(out), list(zip(starts,ends,symbols))

root=Path(__file__).parent
for i in range(1,4):
    msg,runs=decode(root/f'best{i}.wav')
    print(f'part {i}: {msg}')
