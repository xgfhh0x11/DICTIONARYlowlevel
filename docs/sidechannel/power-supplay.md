# POWER-SUPPLaY

> Turn a computer's switching power supply into a crude speaker by modulating its switching frequency, exfiltrating data acoustically from air-gapped (and even audio-gapped) machines with no audio hardware and no special privileges.

## Mechanism

!!! note "Why it works"
    A PC's power supply unit (PSU) is a **switched-mode power supply (SMPS)**:
    it chops the input voltage on and off at a high *switching frequency* and
    filters the result back to DC. The internal capacitors and transformers
    physically vibrate at — and at harmonics of — that switching frequency
    (the familiar "coil whine"). The switching frequency is not fixed: it
    tracks the **load** the SMPS has to supply.

    The invariant POWER-SUPPLaY exploits is that *CPU/workload activity changes
    the current the PSU must deliver, which changes its switching frequency,
    which changes the audible tones radiated by its passive components.* By
    deliberately ramping the CPU load up and down in a controlled pattern,
    unprivileged software can **steer the PSU's acoustic emanation** and encode
    bits into it — using the power supply as an involuntary, low-fidelity
    loudspeaker. This defeats the "audio-gap" countermeasure of removing or
    disabling speakers, because the sound source is the PSU itself, not any
    audio device.

## Walkthrough

The transmitter is an ordinary user-mode process. It modulates CPU/core load to
push the PSU switching frequency to encode binary data; a nearby receiver
(e.g. a smartphone microphone) demodulates the resulting tones.

The core primitive is a controllable busy/idle duty cycle pinned to cores:

```c
// Conceptual transmitter: shape PSU load to emit a tone of frequency f for dt.
// Busy loops raise the current draw; sleeps drop it. The duty cycle / repetition
// rate is what the PSU's switching stage tracks and radiates acoustically.
void emit_tone(double f_hz, double dt_s) {
    long period_ns = (long)(1e9 / f_hz);
    struct timespec on  = { 0, period_ns / 2 };
    struct timespec off = { 0, period_ns / 2 };
    double end = now() + dt_s;
    while (now() < end) {
        busy_spin(on.tv_nsec);     // pull load up  -> shifts switching freq
        nanosleep(&off, NULL);     // let load fall  -> shifts it back
    }
}
```

Bits are carried with simple modulation (the paper uses on/off / frequency-shift
keying of these tones):

```text
bit '1' -> emit_tone(F1, T)
bit '0' -> emit_tone(F0, T)   // or silence for OOK
```

The reported channel parameters from the paper:

```text
emanation band      : 0 - 24 kHz (audible + near-ultrasonic)
max bit rate        : ~50 bit/s
effective distance  : up to ~5 m to a microphone
privileges          : ordinary user-mode process; no root, no HW access
targets             : PC workstations/servers, embedded & IoT devices,
                      including machines with NO audio hardware at all
```

!!! warning
    The channel is low-bandwidth and noisy — it is suited to small, high-value
    secrets (keystrokes, encryption keys, credentials), not bulk transfer. It is
    a covert *exfiltration* channel: it presumes the air-gapped host is already
    compromised by malware that has the data to send.

## Detection

- **Acoustic monitoring** of the audible/near-ultrasonic band near equipment can
  reveal the structured tone patterns.
- **Behavioral**: a process driving rhythmic, frequency-specific CPU load
  oscillations (busy/idle bursts at acoustic rates) is anomalous and observable
  via performance counters / scheduler telemetry.

## Mitigation

- **Zone separation / audio-gap hardening** is insufficient on its own — this is
  the point of the attack. Physical countermeasures: place sensitive air-gapped
  hosts in shielded/sound-isolated enclosures, or ban microphone-bearing devices
  from the secured zone.
- **Signal jamming**: deliberate background acoustic noise in the relevant band.
- **Hardware**: PSUs with better-damped passives / acoustic filtering reduce
  radiated SNR.

## References

- Mordechai Guri. *POWER-SUPPLaY: Leaking Data from Air-Gapped Systems by Turning the Power-Supplies Into Speakers.* arXiv:2005.00395 — <https://arxiv.org/abs/2005.00395>
