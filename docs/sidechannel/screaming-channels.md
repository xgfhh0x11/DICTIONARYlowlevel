# Screaming Channels

> On a mixed-signal chip the digital crypto core and the radio transmitter share one die — so the EM leakage that a power/EM side channel normally reads up close gets **mixed onto the RF carrier and broadcast by the antenna**, letting an attacker recover keys from meters away.

## Mechanism

!!! note "Why it works"
    A **mixed-signal** system-on-chip (e.g. a Bluetooth/Wi-Fi SoC) puts noisy
    **digital logic** (CPU, crypto accelerator) and a sensitive **analog radio
    transceiver** on the **same silicon substrate**. Classic EM/power side
    channels ([differential power analysis](differential-power-analysis.md),
    [correlation power analysis](correlation-power-analysis.md)) read the
    data-dependent switching activity of the digital logic with a probe placed
    directly on the chip — a centimeters-range attack.

    Screaming Channels removes the range limit. The digital activity couples
    through the shared substrate and power network into the analog front end,
    where it **modulates the RF carrier** the transmitter is already amplifying.
    The leakage therefore appears as **side-bands around the transmit
    frequency**, is amplified by the chip's own power amplifier, and is
    **radiated by the antenna** — the chip literally "screams" its internal
    leakage over the air.

    The leak/transmit/decode invariant:

    - **Leak:** secret-dependent switching in the crypto core (e.g. AES
      SubBytes) produces the usual EM/power signature.
    - **Transmit:** substrate/supply coupling mixes that signature onto the
      radio carrier; the antenna broadcasts it.
    - **Decode:** the attacker captures around the carrier frequency with an
      SDR, demodulates to recover the leakage trace, and applies standard
      power-analysis (CPA / template attacks) to extract the key.

    The result is a power/EM side channel that survives transmission **over many
    meters** instead of millimeters.

## Walkthrough

The attacker needs a software-defined radio tuned near the device's transmit
frequency and a power-analysis toolchain. Conceptual pipeline:

```text
1. LOCATE  : identify the target's TX frequency (e.g. the 2.4 GHz ISM band for
             a BLE SoC) and the leakage side-bands offset from the carrier.
2. CAPTURE : with the device transmitting, record IQ samples around the carrier
             using an SDR (the leakage rides on the radio signal).
3. EXTRACT : demodulate / down-convert to recover the amplitude trace that
             carries the digital switching signature, time-aligned to each
             encryption.
4. ATTACK  : run correlation power analysis or a template attack over many
             traces to recover the AES-128 key byte by byte.
```

```python
# Conceptual outline only (not runnable as-is): collect traces while the
# target encrypts known plaintexts, then correlate a leakage model.
traces  = sdr_capture(center_hz=TX_FREQ, span_hz=BANDWIDTH, n=N_TRACES)
aligned = demodulate_and_align(traces)          # recover switching signature
key     = correlation_power_analysis(aligned,   # standard CPA over AES SubBytes
                                     plaintexts,
                                     leakage_model="HW(sbox_out)")
```

??? example "Demonstrated result (Camurati et al., CCS 2018)"
    ```text
    Target      : Nordic nRF52832 mixed-signal BLE SoC running tinyAES (AES-128)
    Channel     : crypto EM leakage coupled onto the 2.4 GHz radio carrier
    Recovery    : correlation power analysis / template attack on captured,
                  demodulated traces
    Range       : key recovery demonstrated at a distance (meters, far beyond
                  the centimeter range of conventional EM probing)
    ```

!!! warning "Distance depends on environment"
    Achievable range varies with antenna, gain, line-of-sight, and the number
    of traces collected; treat any single distance figure as setup-specific
    rather than a fixed property of the device.

## Detection

- Hard to detect from software — the leak is a physical RF emission. Spectrum
  monitoring near the device's TX band can reveal anomalous side-band energy
  correlated with crypto activity.

## Mitigation

- Physical/layout isolation between digital crypto and the analog radio
  (guard rings, separate supplies/substrate isolation) to cut the coupling
  path.
- Algorithmic protections that defeat power analysis regardless of channel:
  masking, hiding, and shuffling of the crypto implementation; constant-time,
  data-independent execution.
- Avoid performing key-dependent crypto **while the radio is actively
  transmitting**, removing the carrier that would broadcast the leakage.

## References

- [Screaming Channels: When Electromagnetic Side Channels Meet Radio Transceivers (CCS 2018 preprint, EURECOM)](https://www.s3.eurecom.fr/docs/ccs18_camurati_preprint.pdf)
- [Screaming Channels (ACM CCS 2018)](https://dl.acm.org/doi/10.1145/3243734.3243802)
