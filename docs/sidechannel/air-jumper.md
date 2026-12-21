# aIR-Jumper

> Use the infrared LEDs of network surveillance cameras as a bidirectional, human-invisible optical covert channel to exfiltrate data from and infiltrate commands into air-gapped networks.

## Mechanism

!!! note
    Modern security cameras have **IR LEDs** for night vision, and their image
    sensors are optically sensitive to near-IR. Crucially, IR light is
    **invisible to humans but visible to camera sensors**, so blinking the IR
    array is a covert optical channel hiding in plain sight. The invariant for
    **exfiltration**: malware on a host that controls a networked camera can
    toggle that camera's IR LEDs (on/off, OOK), and an external observer with
    any IR-capable camera records the blinks and decodes them. The invariant
    for **infiltration**: an outside attacker shines a modulated IR source
    (e.g. an IR-emitting lamp or another camera's LEDs) at the surveillance
    camera; malware inside reads the per-frame brightness of that light source
    out of the video stream and decodes inbound commands. Because surveillance
    cameras are frequently mounted facing both indoors and outdoors and are
    reachable across the air gap on the camera network, they form a ready-made
    optical bridge.

## Walkthrough

### Exfiltration (data out)

```python
# Pseudocode: malware drives the camera's IR LED via its control API.
# OOK: LED ON = 1, OFF = 0, held for one symbol period.
def exfiltrate(data_bits, symbol_ms):
    send_preamble()
    for bit in data_bits:
        camera.set_ir_led(bit)        # vendor API / ONVIF / firmware hook
        sleep_ms(symbol_ms)
    camera.set_ir_led(0)
```
An attacker outside records the camera with a camcorder/phone and demodulates
per-frame IR brightness back to bits.

### Infiltration (commands in)

```python
# Malware samples the average brightness of the camera's video frames.
def infiltrate(symbol_ms):
    bits = []
    for _ in range(N):
        frame = camera.capture()
        bits.append(1 if frame.mean_brightness() > THRESHOLD else 0)
        sleep_ms(symbol_ms)
    return decode(bits)   # external attacker flashed a modulated IR lamp
```

??? example "Expected results (from the paper)"
    ```
    Exfiltration: ~20 bit/s per camera, range tens of meters
    Infiltration: >100 bit/s per camera, range hundreds of meters to km
    Channel:      near-IR, invisible to humans, recovered from video frames
    ```

## Detection

Monitor cameras for anomalous IR-LED toggling not tied to ambient light;
video analytics for periodic IR flicker; firmware integrity checks on camera
software; watch for unexpected processes accessing camera IR controls.

## Mitigation

Disable or physically cover IR LEDs where night vision is unneeded; restrict
and authenticate camera control APIs; place IR filters; segment camera
networks; window films and shutters to block external IR line-of-sight.

## References

- [aIR-Jumper: Covert Air-Gap Exfiltration/Infiltration via Security Cameras & Infrared (IR) (arXiv:1709.05742)](https://arxiv.org/abs/1709.05742)
