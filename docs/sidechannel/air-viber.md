# AiR-ViBeR

> Exfiltrate data from an air-gapped computer by controlling fan-induced surface vibrations, sensed by the accelerometer of a smartphone resting on the same surface.

## Mechanism

!!! note
    A computer's cooling fans spin at a controllable RPM, and the resulting
    mechanical imbalance couples vibration into the chassis and the surface
    (desk/table) it sits on. The invariant: **fan RPM determines a
    low-frequency vibrational tone**, and software can change fan speed (via the
    embedded controller / thermal interfaces), so software controls the
    vibration. A smartphone lying on the same surface has a MEMS
    **accelerometer** sensitive to those vibrations. Critically, on Android/iOS
    the accelerometer is treated as a "zero-permission" sensor — **any app can
    sample it without user consent** — which makes the receiver stealthy.
    Encoding bits over a low-frequency vibrational carrier (e.g. mapping `0`/`1`
    to two fan-speed setpoints) lets the malware transmit; the phone app FFTs
    the accelerometer stream to recover the tone and demodulate.

## Walkthrough

Transmitter: malware on the air-gapped host modulating fan speed. Receiver: a
malicious phone app on the same desk reading the accelerometer.

```c
// Transmitter: B-FSK over fan RPM. Two setpoints -> two vibration tones.
void send_bit(int bit) {
    int rpm = bit ? RPM_HIGH : RPM_LOW;     // e.g. write to PWM / hwmon
    set_fan_speed(rpm);                     // platform fan-control interface
    msleep(SYMBOL_MS);                      // hold for one symbol
}
```

```python
# Receiver (Android app): sample accelerometer, FFT, threshold the carrier bin.
def recv():
    samples = read_accelerometer(rate_hz=SR, n=SYMBOL_SAMPLES)
    spectrum = np.fft.rfft(samples - np.mean(samples))
    p_high = abs(spectrum[bin_for(F_HIGH)])
    p_low  = abs(spectrum[bin_for(F_LOW)])
    return 1 if p_high > p_low else 0
```

??? example "Expected results (from the paper)"
    ```
    Carrier:    low-frequency surface vibration (fan-induced)
    Modulation: fan-speed (RPM) keying
    Receiver:   smartphone MEMS accelerometer (no permission required)
    Bit rate:   ~0.5 bit/s
    Constraint: phone must share the surface with the host
    ```

## Detection

Watch for software-driven fan-speed modulation uncorrelated with thermal load;
restrict access to fan-control interfaces; monitor for sustained periodic RPM
patterns.

## Mitigation

Lock down fan-control (embedded controller / `hwmon`) access; mechanically
isolate or dampen chassis-to-surface coupling; ban phones on the same surface
as secured machines; OS-level rate limiting / permission-gating of motion
sensors.

## References

- [AiR-ViBeR: Exfiltrating Data from Air-Gapped Computers via Covert Surface ViBrAtIoNs (arXiv:2004.06195)](https://arxiv.org/abs/2004.06195)
