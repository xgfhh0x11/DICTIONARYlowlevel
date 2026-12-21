# AirHopper

> Exfiltrate data from an air-gapped PC by modulating FM radio signals out of the video/display cable and receiving them on a nearby mobile phone's FM receiver.

## Mechanism

!!! note
    A computer's video subsystem is an unintentional radio transmitter. The
    cable carrying pixel data between the GPU and the monitor (VGA/DVI/HDMI)
    is driven at the pixel clock — tens to hundreds of MHz — and radiates
    harmonics that fall squarely inside the **commercial FM broadcast band
    (88–108 MHz)**. By choosing the displayed pixel pattern, refresh timing,
    and which dot-clock harmonic to ride, malware controls the **amplitude and
    frequency** of that emission. Encoding bits as on/off (or A/B frequency)
    modulation of the emission turns the display into a software-defined FM
    transmitter that needs no extra hardware. A garden-variety smartphone
    already contains an FM receiver chip (and antenna in its headphone wire),
    so the *receiver* is an off-the-shelf, already-compromised device sitting
    in a pocket meters away. The invariant: emanation power is a deterministic
    function of what software draws on screen, so software can transmit.

## Walkthrough

The transmitter is malware on the isolated workstation; the receiver is a
rogue app on a phone using its FM tuner.

1. **Pick a carrier.** Sweep the FM band on the phone to find a video-clock
   harmonic with good SNR (often around 100 MHz for typical pixel clocks).

2. **Generate the emission.** Render full-screen horizontal-stripe patterns;
   alternating stripe frequencies shift spectral energy. A conceptual encoder:

```c
// Draw a striped frame whose spatial frequency sets the radiated tone.
// Toggling between two patterns => binary FSK on the FM carrier.
void emit_bit(int bit) {
    int period = bit ? 4 : 8;          // stripe period in pixels
    for (int y = 0; y < HEIGHT; y++)
        for (int x = 0; x < WIDTH; x++)
            framebuffer[y*WIDTH + x] = ((x / period) & 1) ? 0xFFFFFF : 0x000000;
    present_frame();                   // hold for one symbol period
}
```

3. **Modulate.** Audio-modulate the carrier (the original work demonstrates
   A-FSK / audio tones) so the phone's *demodulated FM audio* carries the data
   stream, then frame and FEC-encode bytes on top.

??? example "Expected results (from the paper)"
    ```
    Range:      1 – 7 meters
    Bandwidth:  13 – 60 bytes/sec
    Receiver:   stock smartphone FM radio (e.g. via headphone-cord antenna)
    Carrier:    FM band, video dot-clock harmonics (~80–110 MHz)
    ```
    Sufficient to exfiltrate keystrokes, passwords, and small keys from a
    network-isolated host to a phone the operator never knew was malicious.

## Detection

Spectrum monitoring for anomalous, data-correlated emissions in the FM band
near sensitive hosts; RF shielding (TEMPEST-style enclosures); banning mobile
phones in secure areas; and "audio/video gap" policies. Reducing display
emanation (shielded cables, lower-contrast patterns) raises the noise floor.

## Mitigation

Faraday-caged rooms, zone separation between isolated machines and any
receiver-capable device, host hardening to prevent the malware foothold in the
first place, and signal-jamming the FM band in high-security facilities.

## References

- [AirHopper: Bridging the Air-Gap between Isolated Networks and Mobile Phones using Radio Frequencies (arXiv:1411.0237)](https://arxiv.org/abs/1411.0237)
- [Guri et al., 9th Int. Conf. on Malicious and Unwanted Software (MALWARE), 2014](https://ieeexplore.ieee.org/document/6703187)
