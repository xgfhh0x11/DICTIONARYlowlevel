# BRIGHTNESS

> Exfiltrate data from an air-gapped workstation by making tiny, human-imperceptible changes to LCD screen brightness that a camera can record and decode.

## Mechanism

!!! note
    An LCD's perceived brightness is a continuous, software-controllable value
    (backlight level / per-pixel luminance). The human visual system is
    insensitive to **small, gradual brightness changes**, but a camera's image
    sensor integrates luminance precisely and can resolve sub-perceptual
    deltas frame by frame. The invariant: malware can modulate the **average
    luminance of the displayed image** by a few percent — below the human
    just-noticeable-difference — while a camera (local CCTV, webcam, or a
    smartphone pointed at the screen) records the screen and recovers the
    brightness time-series. Mapping `1` to a slightly brighter frame and `0` to
    a slightly dimmer frame turns the monitor into a covert optical
    transmitter that looks, to a person in the room, completely static.

## Walkthrough

Transmitter: malware adjusting screen luminance. Receiver: a camera observing
the screen; offline processing extracts mean brightness per frame.

```c
// Transmitter: OOK by nudging overall luminance by a sub-perceptual delta.
// Apply a faint full-screen overlay or scale the gamma/backlight.
void send_bit(int bit) {
    float lum = bit ? (BASE + DELTA) : (BASE - DELTA);  // DELTA a few %
    set_screen_luminance(lum);   // e.g. xrandr --brightness, or overlay alpha
    sleep_ms(SYMBOL_MS);         // hold one symbol period
}
```

```python
# Receiver: decode the recorded video into bits via mean-frame brightness.
import cv2, numpy as np
def decode(video):
    cap = cv2.VideoCapture(video); series = []
    while True:
        ok, frame = cap.read()
        if not ok: break
        series.append(frame.mean())          # average luminance per frame
    series = np.array(series)
    sync(series)                             # align to preamble
    return [1 if s > threshold else 0 for s in sampled_symbols(series)]
```

??? example "Expected results (from the paper)"
    ```
    Channel:    optical, sub-perceptual LCD brightness modulation
    Receiver:   local security camera / webcam / smartphone camera
    Invisible:  brightness delta below human JND
    Payload:    keystrokes, passwords, small keys from the isolated host
    ```

## Detection

Camera-side analysis for periodic low-amplitude brightness flicker; host-side
monitoring of unexpected processes adjusting gamma/backlight/overlays;
policy bans on cameras with line-of-sight to sensitive monitors.

## Mitigation

Remove or shield cameras facing secure displays; privacy filters / polarizers;
disallow programmatic brightness/overlay changes on hardened endpoints;
randomized brightness dithering to mask a hidden carrier.

## References

- [BRIGHTNESS: Leaking Sensitive Data from Air-Gapped Workstations via Screen Brightness (arXiv:2002.01078)](https://arxiv.org/abs/2002.01078)
