# ETHERLED

> Exfiltrate data from an air-gapped machine by blinking the network card's status LEDs in Morse/binary and recording them with a remote camera.

## Mechanism

!!! note "Why it works"
    A network interface controller (NIC) drives small **status/activity LEDs**.
    Their state is **software-observable and software-controllable** — link
    speed and activity normally toggle them, but documented driver controls (and
    on some adapters undocumented firmware commands) let malware set them
    deliberately. An air gap blocks network and electromagnetic exfiltration, but
    it does **not** block line-of-sight to a blinking LED.

    The leak/transmit/decode invariant of this **optical covert channel**:

    - **Leak/encode:** malware on the air-gapped host serializes a secret (key,
      password) and encodes it with a simple scheme — **Morse code** or on/off
      binary modulation — by turning the NIC LED(s) on and off, alternating
      states or colors.
    - **Transmit:** the LED emits visible light; the channel is optical and
      survives the air gap.
    - **Decode:** a remote camera (a hidden camera, a drone, or a compromised
      surveillance camera) records the blinking from **tens to hundreds of
      meters** and demodulates the symbols back into bits.

## Walkthrough

The transmitter modulates the LED state at a fixed symbol period (conceptual
Morse on a Linux host with a controllable LED via sysfs/ethtool):

```bash
# Conceptual: drive a NIC activity LED on/off as Morse dots/dashes.
# Real driver/firmware control varies by NIC; see the paper for details.
LED=/sys/class/leds/eth0::activity/brightness   # if the driver exposes it
dot()  { echo 1 > $LED; sleep 0.2; echo 0 > $LED; sleep 0.2; }
dash() { echo 1 > $LED; sleep 0.6; sleep 0.0; echo 0 > $LED; sleep 0.2; }
# 'S' = ... , 'O' = ---  (SOS):
dot; dot; dot;  dash; dash; dash;  dot; dot; dot;  sleep 1
```

A receiver records the LED with a camera and thresholds per-frame brightness to
recover symbol on/off durations, then maps durations back to Morse/bits.

??? example "Receiver demodulation (conceptual)"
    ```text
    frame brightness -> threshold -> on/off run-lengths
    [.. .. ..][--- --- ---][.. .. ..]  => S O S
    throughput: a few bits/s; distance: tens-hundreds of meters with optics
    ```

## Detection

- Camera/optical monitoring of equipment; covering or removing status LEDs.
- Auditing for unexpected, patterned NIC LED activity inconsistent with traffic.

## Mitigation

- Physically tape over / disable LEDs in secure facilities; ban cameras with
  line-of-sight; place air-gapped equipment in LED-shielded enclosures.

## References

- [ETHERLED: Sending Covert Morse Signals from Air-Gapped Devices via NIC LEDs (arXiv 2208.09975)](https://arxiv.org/abs/2208.09975)
