# CTRL-ALT-LED

> Air-gap optical exfiltration that encodes data by blinking the Caps/Num/Scroll-Lock keyboard LEDs, read by a nearby camera or light sensor.

## Mechanism

Malware already resident on an air-gapped host modulates the three standard keyboard indicator LEDs (Caps-Lock, Num-Lock, Scroll-Lock) by toggling their state through the OS/USB-HID interface — no keyboard hardware or firmware modification is needed.

!!! note
    Bits are encoded into the on/off (and timing) pattern of the LEDs. The channel is purely optical and is invisible to network monitoring and DLP systems. A programmatic LED state change is a directly observable photon emission carrying one or more bits per transition, decoded by an optical receiver in line of sight.

## Walkthrough

1. **Collect.** The implant gathers target data (keys, credentials).
2. **Modulate.** It serializes data into a bit stream and drives LED state changes via the keyboard's USB-HID `SetReport`/LED interface, using a modulation/framing protocol (preamble + payload).
3. **Parallelize.** Three LEDs give three channels for higher aggregate throughput.
4. **Receive.** An optical receiver in line of sight records the flicker and decodes it.

Measured rates: up to **~3000 bit/s per LED** with a dedicated light sensor; **>120 bit/s** with smartphone cameras (frame-rate limited). Receivers tested include light sensors, remote/security/extreme cameras, and smartphone cameras (evil-maid / insider scenario).

## Detection

Camera/optical monitoring of endpoints; alert on anomalous high-frequency LED toggling at the OS/HID layer.

## Mitigation

Policy bans on cameras/recording devices near air-gapped machines; covering, disconnecting, or disabling keyboard LEDs; HID/driver restrictions preventing software LED control.

## References

- [CTRL-ALT-LED: Leaking Data from Air-Gapped Computers via Keyboard LEDs (arXiv:1907.05851)](https://arxiv.org/abs/1907.05851)
