# USBee

> Turn an unmodified USB device into a short-range RF transmitter by writing crafted byte streams to its data bus — exfiltrating data from an air-gapped host with no hardware implant.

## Mechanism

!!! note "Why it works"
    A USB connector's data lines (D+/D-) carry high-speed differential signaling.
    Any switching digital bus radiates electromagnetic energy, and the spectral
    content of that radiation depends on the *bit pattern* being driven. USBee
    (Guri, Monitz, Elovici — PST 2016) observes that software can **choose what
    bytes to transfer** over a normal USB device and thereby **shape the emitted
    spectrum on purpose**, with no firmware or hardware modification of the
    device. By sending sequences that drive the bus at a controlled rate, the
    software produces emissions in the **240–480 MHz** band, and by switching
    between two such patterns it performs **binary frequency-shift keying
    (B-FSK)** — one byte pattern = "0", another = "1".

    The invariant exploited: *a USB device's data bus is an unintentional but
    controllable antenna; the carrier and modulation are a deterministic
    function of the byte stream that ordinary unprivileged software can emit.*
    This bridges an **air gap** — no network, no special peripheral — to a nearby
    software-defined-radio receiver, defeating physical isolation as a
    confidentiality boundary.

## Walkthrough

USBee runs as software on the (already-compromised) air-gapped host and a
GNU Radio receiver sits nearby.

1. **Modulate.** To send a bit, write a crafted sequence of bytes to the USB
   device so the data bus emits the carrier for that symbol (B-FSK: two distinct
   byte patterns map to the two FSK tones in the 240–480 MHz range).
2. **Frame the data.** Serialize the secret (key, password) into a bitstream and
   transmit it bit by bit at the channel rate.
3. **Receive.** A nearby SDR captures the 240–480 MHz emission; a GNU Radio flow
   demodulates the B-FSK back to bits.

```text
# Conceptual transmit loop on the air-gapped host (no device modification)
for bit in serialize(secret):
    pattern = TONE_1 if bit else TONE_0      # two byte patterns => two FSK tones
    write_to_usb_bus(pattern)                # drives D+/D-, radiates 240-480 MHz

# Receiver side: GNU Radio
#   SDR source -> band-pass (240-480 MHz) -> FSK demod -> framer -> bytes
```

??? example "Reported parameters"
    ```text
    Carrier band:     240-480 MHz (USB high-speed data-bus emission)
    Modulation:       binary FSK (B-FSK)
    Throughput:       ~20-80 bytes/sec  (enough for a 4096-bit key in seconds)
    Range:            ~few meters; up to ~8 m when a short USB cable acts as antenna
    Receiver:         software-defined radio + GNU Radio demodulator
    Requirement:      any unmodified USB device; unprivileged software on host
    ```

## Detection

- **RF monitoring** of the 240–480 MHz band near sensitive equipment for
  anomalous B-FSK-shaped emissions.
- Host-side: unusual, patterned USB bus activity with no functional purpose;
  USB device whitelisting and data-transfer policy enforcement.

## Mitigation

- **Faraday shielding / TEMPEST zoning** of air-gapped systems and enforced RF
  separation distances.
- Ban or physically remove USB devices from secured hosts; signal-jamming or
  spectrum monitoring in the protected area.
- Part of the air-gap EM exfiltration family alongside airhopper, gsmem,
  magneto, and screaming-channels.

## References

- Mordechai Guri, Matan Monitz, Yuval Elovici. *USBee: Air-Gap Covert-Channel
  via Electromagnetic Emission from USB.* PST 2016 —
  <https://arxiv.org/abs/1608.08397>
- Ben-Gurion University Cyber Security Center —
  <https://cyber.bgu.ac.il/usbee-air-gap-covert-channel-via-electromagnetic-emission-from-usb/>
