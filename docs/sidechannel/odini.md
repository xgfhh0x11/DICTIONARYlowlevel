# ODINI

> Exfiltrate data from a Faraday-caged, air-gapped computer by modulating CPU core load to emit **low-frequency magnetic fields** — which, unlike electromagnetic radiation, pass through metal shielding — and decoding them on a nearby magnetic sensor.

## Mechanism

!!! note "Why it works"
    Air-gapped machines holding the most sensitive data are sometimes enclosed in
    a **Faraday cage** to block electromagnetic radiation (EMR). ODINI exploits a
    physics gap in that defense: **low-frequency magnetic fields propagate through
    the air, penetrating metal shielding** — the paper's intuition is that a
    "compass still works inside a Faraday cage." A Faraday cage attenuates
    high-frequency EMR but does not stop quasi-static / low-frequency magnetic
    fields.

    The transmit/leak/decode chain:

    - **Source:** current flowing through the CPU produces a magnetic field whose
      strength tracks the **load on the CPU cores**. Malware on the air-gapped
      host modulates this load, and therefore the emitted magnetic field, in
      software.
    - **Transmit:** data is encoded with amplitude-shift keying (ASK) and
      frequency-shift keying (FSK) by switching cores between heavy computation
      and idle to produce distinguishable magnetic signal states.
    - **Decode:** a nearby **magnetic sensor (magnetometer)** records the field
      and demodulates the bitstream — even through the cage wall.

    Crucially the malware "does not require special privileges (e.g., root) and
    can successfully operate from within isolated virtual machines (VMs)," because
    generating CPU load is an ordinary, unprivileged operation.

## Walkthrough

The transmitter is just controlled CPU load. To emit a logical state, the
malware busies a number of cores; to emit the other, it idles them. Tuning the
busy/idle cadence sets the carrier frequency for FSK.

```c
// Conceptual ODINI transmitter: modulate CPU load -> magnetic field.
// '1' = saturate cores at frequency f1; '0' = saturate at frequency f0 (FSK).
void emit_bit(int bit) {
    double period_us = bit ? PERIOD_F1 : PERIOD_F0;
    for (int t = 0; t < BIT_DURATION_US; t += period_us) {
        busy_loop(period_us / 2);   // CPU load high  -> strong magnetic field
        idle(period_us / 2);        // CPU load low   -> weak magnetic field
    }
}

void transmit(const uint8_t *payload, size_t n) {
    for (size_t i = 0; i < n; i++)
        for (int b = 7; b >= 0; b--)
            emit_bit((payload[i] >> b) & 1);
}
```

Reported results:

```text
receiver           magnetic sensor (magnetometer) near the chassis
range              ~100-150 cm from the computer
max bit rate       up to ~40 bit/s
modulation         amplitude-shift keying (ASK) / frequency-shift keying (FSK)
defeats            standard Faraday-cage EMR shielding
```

!!! warning
    ODINI is a **short-range** covert channel: the receiver must be on the order
    of one to a few meters away, and throughput is tens of bits per second.
    It is an isolation-bypass result for high-security air-gapped/Faraday
    environments, not a long-haul exfiltration channel. (The companion MAGNETO
    work shows the same CPU technique read by a smartphone magnetometer at much
    closer range and lower rate.)

## Mitigation

- **Physical separation / zoning:** keep untrusted devices (phones, sensors) well
  outside the ~1.5 m emission range of sensitive machines.
- **Magnetic shielding:** specialized mu-metal / active magnetic shielding (not
  ordinary Faraday cages) attenuates the low-frequency field.
- **Host hardening / monitoring:** detect anomalous, structured CPU-load patterns
  characteristic of a magnetic transmitter; signal jamming with a controlled
  magnetic noise source.

## References

- [ODINI: Escaping Sensitive Data from Faraday-Caged, Air-Gapped Computers via Magnetic Fields (arXiv:1802.02700)](https://arxiv.org/abs/1802.02700)
- [ODINI — IEEE Transactions on Information Forensics and Security (IEEE Xplore)](https://ieeexplore.ieee.org/document/8820015/)
- [Mind the Gap — Ben-Gurion University cyber research overview](https://cyber.bgu.ac.il/mind-the-gap-this-researcher-steals-data-with-noise-light-and-magnets/)
