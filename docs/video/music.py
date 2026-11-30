# Original ambient/electronic bed: A minor, 96 bpm. python3 music.py total_seconds starts... out.wav
import sys, numpy as np
from scipy.io import wavfile
from scipy.signal import butter, sosfilt

SR = 48000
T = float(sys.argv[1]); starts = [float(x) for x in sys.argv[2].split(',')]; out = sys.argv[3]
N = int(T * SR); t = np.arange(N) / SR
L = np.zeros(N); R = np.zeros(N)
bpm = 96; beat = 60 / bpm; bar = 4 * beat
hz = lambda m: 440 * 2 ** ((m - 69) / 12)
# Am, F, C, G (two bars each)
chords = [[57, 60, 64], [53, 57, 60], [48, 55, 60], [55, 59, 62]]
bass = [45, 41, 48, 43]
s_arp, s_beat, s_drop, s_out = starts[2], starts[3], starts[8], starts[9]

def env_ar(n, a, r):
    e = np.ones(n); ai = min(n, int(a * SR)); ri = min(n, int(r * SR))
    e[:ai] = np.linspace(0, 1, ai); e[n - ri:] *= np.linspace(1, 0, ri); return e

def lp(x, f):
    return sosfilt(butter(2, f, 'low', fs=SR, output='sos'), x)

def add(sig, start, pan=0.0, gain=1.0):
    i = int(start * SR); j = min(N, i + len(sig))
    if j <= i: return
    s = sig[: j - i] * gain
    L[i:j] += s * (1 - pan) / 2 ** .5 * 1.2; R[i:j] += s * (1 + pan) / 2 ** .5 * 1.2

# pad: detuned saws per chord, 2 bars, lowpassed
ci = 0; pos = 0.0
while pos < T:
    ch = chords[ci % 4]; n = int(2 * bar * SR) + int(0.8 * SR); tt = np.arange(n) / SR
    sig = np.zeros(n)
    for m in ch:
        for det in (-0.12, 0.0, 0.12):
            f = hz(m) * 2 ** (det / 12)
            sig += 2 * ((tt * f + np.random.rand()) % 1) - 1
    cutoff = 700 if pos < s_arp else 1100
    sig = lp(sig, cutoff) * env_ar(n, 1.2, 1.5) * 0.05
    add(sig, pos, pan=-0.2 if ci % 2 else 0.2)
    # sub bass
    nb = int(2 * bar * SR); tb = np.arange(nb) / SR
    b = np.sin(2 * np.pi * hz(bass[ci % 4] - 12) * tb) * env_ar(nb, 0.3, 0.6) * (0.10 if pos >= s_beat else 0.06)
    add(b, pos)
    pos += 2 * bar; ci += 1

# arpeggio pluck, 8th notes, from scene 3 until the outro
k = 0; pos = s_arp
pattern = [0, 1, 2, 1, 2, 0, 1, 2]
while pos < s_out:
    ch = chords[int(pos // (2 * bar)) % 4]; m = ch[pattern[k % 8]] + 12
    n = int(0.45 * SR); tt = np.arange(n) / SR
    tone = (np.sin(2 * np.pi * hz(m) * tt) + 0.4 * np.sin(2 * np.pi * hz(m) * 2 * tt)) * np.exp(-tt * 9)
    add(tone * 0.07, pos, pan=0.35 if k % 2 else -0.35)
    pos += beat / 2; k += 1

# soft kick + hats from scene 4, thinned in the map scene, gone in the outro
pos = s_beat; k = 0
while pos < s_out:
    if pos < s_drop or k % 2 == 0:
        n = int(0.35 * SR); tt = np.arange(n) / SR
        f = 45 + 90 * np.exp(-tt * 30)
        kick = np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-tt * 9)
        add(kick * 0.22, pos)
    hn = int(0.06 * SR)
    hat = sosfilt(butter(2, 7000, 'high', fs=SR, output='sos'), np.random.randn(hn)) * np.exp(-np.arange(hn) / SR * 60)
    add(hat * 0.03, pos + beat / 2, pan=0.3)
    pos += beat; k += 1

# outro: final Am swell
n = int((T - s_out) * SR); tt = np.arange(n) / SR; sig = np.zeros(n)
for m in [45, 57, 60, 64, 69]:
    sig += 2 * ((tt * hz(m)) % 1) - 1
add(lp(sig, 900) * env_ar(n, 0.4, 2.5) * 0.06, s_out)

mix = np.stack([L, R], 1)
fade = int(2.5 * SR); mix[:int(2 * SR)] *= np.linspace(0, 1, int(2 * SR))[:, None]; mix[-fade:] *= np.linspace(1, 0, fade)[:, None]
mix /= np.abs(mix).max() + 1e-9
wavfile.write(out, SR, (mix * 0.8 * 32767).astype(np.int16))
