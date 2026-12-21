# Fansmitter

> Exfiltrate data acoustically from a speakerless air-gapped computer by modulating CPU/GPU/chassis fan speed, whose blade-pass tone is picked up by a nearby microphone.

## Mechanism

!!! note "Why it works"
    Secure ("audio-gapped") machines often have **no speakers** to block acoustic
    exfiltration. But they still have **fans** (CPU, GPU, chassis), and software
    can **regulate fan RPM**. A spinning fan emits a tone at its **blade pass
    frequency (BPF)** — roughly `RPM/60 × number_of_blades` — and that tone shifts
    when the RPM changes.

    The leak/transmit/decode invariant of this **acoustic covert channel**:

    - **Leak/encode:** malware maps secret bits to **two (or more) fan speeds**.
      Switching the fan between, say, a low RPM and a high RPM produces two
      distinct BPF tones — a frequency-shift / on-off keying of the acoustic
      carrier.
    - **Transmit:** the fan's mechanical noise propagates as sound through the
      air gap.
    - **Decode:** a nearby microphone (e.g. a smartphone) records the audio,
      performs an FFT, tracks the BPF tone, and demaps the frequencies back into
      bits.

    Throughput is very low (a few bits per minute to a few bits per second
    depending on settings/distance), but it defeats the audio-gap assumption.

## Walkthrough

The transmitter drives fan RPM to encode bits (conceptual; real control is via
the PWM/hwmon interface or vendor firmware):

```bash
# Conceptual: B-FSK by switching fan PWM between two duty cycles.
# Linux example via lm-sensors / hwmon pwm (paths are hardware-specific):
PWM=/sys/class/hwmon/hwmon2/pwm1     # 0-255 fan duty
enable_manual() { echo 1 > ${PWM}_enable; }
send_bit() { [ "$1" = "1" ] && echo 200 > $PWM || echo 90 > $PWM; sleep 2; }
enable_manual
for b in $BITSTREAM; do send_bit "$b"; done   # '1'=high RPM tone, '0'=low
```

The receiver records audio and tracks the dominant low-frequency tone:

```python
# Conceptual receiver: detect BPF tone, threshold to bits.
import numpy as np
spec = np.abs(np.fft.rfft(window))          # FFT of an audio window
tone = freqs[np.argmax(spec[bpf_band])]     # dominant blade-pass tone
bit  = 1 if tone > tone_threshold else 0
```

??? example "Expected demodulation (conceptual)"
    ```text
    audio window -> FFT -> BPF tone:
      ~1000 Hz band == '0' (low RPM),  ~1600 Hz band == '1' (high RPM)
    a few bits/s over short distances
    ```

## Detection

- Acoustic monitoring for anomalous, patterned fan-speed modulation; correlating
  fan RPM changes with thermal load (unexplained RPM swings are suspicious).

## Mitigation

- Ban microphones/phones near secure equipment; use fanless designs or
  fixed-speed fans; software policies that forbid programmatic fan control;
  acoustic jamming/white noise in the room.

## References

- [Fansmitter: Acoustic Data Exfiltration from (Speakerless) Air-Gapped Computers (arXiv 1606.05915)](https://arxiv.org/pdf/1606.05915)
- [Fansmitter — Computers & Security (2020), ACM DL](https://dl.acm.org/doi/abs/10.1016/j.cose.2020.101721)
