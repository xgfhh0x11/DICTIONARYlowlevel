# Acoustic Cryptanalysis

> Extract RSA secret keys from a laptop by recording the high-pitched sound its voltage-regulation circuitry emits while decrypting chosen ciphertexts.

## Mechanism

!!! note
    A computer's power-supply and voltage-regulation components (capacitors,
    coils — "coil whine") vibrate at frequencies that depend on the
    instantaneous **CPU power draw**. Different computations draw different
    current profiles, so the *acoustic emanation* carries information about
    which operations the CPU is executing. The invariant: the **modular
    exponentiation** in RSA (specifically GnuPG's square-and-multiply with CRT)
    has a key-bit-dependent sequence of multiply/reduce operations whose
    power — and therefore acoustic — signature differs for different secret-key
    bits and for different ciphertexts. The hard part is bandwidth: the
    acoustic channel tops out around tens of kHz, **many orders of magnitude
    below the GHz CPU clock**, so individual instructions are invisible. The
    attack overcomes this by using **chosen ciphertexts** that amplify
    key-dependent differences into long, slow, distinguishable signal patterns
    that survive the low-pass acoustic channel, recovering the key bit by bit.

## Walkthrough

The attack is *chosen-ciphertext*: the attacker makes the victim repeatedly
decrypt crafted ciphertexts (e.g. via encrypted email / Enigmail auto-decrypt)
while recording the sound.

1. **Record.** Place a microphone near the laptop (or a parabolic / phone mic
   meters away) and capture during decryptions.

```bash
# Capture the acoustic emanation while triggering decryptions.
arecord -f S16_LE -r 192000 -c 1 capture.wav   # high sample-rate mic
# In parallel, feed chosen ciphertexts to the victim's GnuPG repeatedly.
```

2. **Trigger key-dependent leakage.** Send chosen ciphertexts so that the
   square-and-multiply / CRT reduction takes a key-bit-dependent path,
   producing a distinct, slow acoustic pattern per secret-key bit.

3. **Analyze.** Spectrogram the recording, align per-decryption, and read off
   the key bits from the frequency band that tracks CPU activity.

```python
import scipy.io.wavfile as wav, numpy as np
sr, x = wav.read("capture.wav")
spec = np.abs(np.fft.rfft(x.astype(float)))   # band where power tracks compute
# Per-decryption alignment + classification recovers key bits.
```

??? example "Expected results (from the paper)"
    ```
    Target:    GnuPG RSA (4096-bit), square-and-multiply with CRT
    Channel:   acoustic (coil whine / capacitor vibration), < ~tens of kHz
    Method:    chosen-ciphertext, adaptive bit-by-bit extraction
    Result:    full 4096-bit key in ~1 hour
    Range:     phone next to the laptop, or sensitive mic ~10 m away
    ```
    The same power/EM-dependent signal is also observable as chassis-potential
    or low-bandwidth EM leakage.

## Detection

Hard to detect directly. Anomalous repeated automatic decryptions (the
chosen-ciphertext trigger) are the more visible footprint.

## Mitigation

**RSA blinding** (ciphertext randomization) so chosen ciphertexts no longer
steer the computation; constant-time exponentiation; acoustic dampening /
enclosures; quieter power circuitry; reject or rate-limit unattended automatic
decryption of attacker-supplied ciphertexts.

## References

- [RSA Key Extraction via Low-Bandwidth Acoustic Cryptanalysis (CRYPTO 2014, IACR ePrint 2013/857)](https://eprint.iacr.org/2013/857)
- [Genkin, Shamir, Tromer — project page](https://www.cs.tau.ac.il/~tromer/acoustic/)
