# LED-it-GO / optical LED exfiltration

> Exfiltrating data from an air-gapped computer by modulating the hard-drive activity LED, which malware can blink fast enough to be invisible to a person yet readable by a camera or optical sensor.

## Mechanism
!!! note "Why it works"
    The HDD/SSD activity LED is wired to illuminate on storage I/O, and that I/O is something unprivileged-looking software can generate at will simply by reading and writing the disk. Because the LED responds to read/write operations rather than to any authenticated channel, malware can turn it into a one-way optical transmitter: it does not need to drive the LED directly, only to schedule disk activity whose pattern the LED faithfully reproduces. Light leaves the machine through a window, an open door, or any line of sight to an optical receiver, crossing the air gap that blocks every electrical and network path. Crucially the LED can be switched far faster than the human eye can resolve, so the exfiltration is hidden in what looks like ordinary disk flicker, and a fast photodiode or high-frame-rate camera recovers the bitstream the operator never sees.

## Walkthrough
The covert channel has a transmitter (malware on the air-gapped host) and a receiver (an optical sensor with line of sight).

1. **Encode data into LED activity.** The malware maps bits to LED states. A simple On-Off Keying scheme lights the LED for a `1` and leaves it dark for a `0`; more advanced schemes use blink frequency. Guri et al. drove the LED at rates up to roughly 5800 blinks/second — well above the flicker-fusion threshold, so it appears as steady or normal flicker to an onlooker.

```c
// Conceptual transmitter: cause disk I/O to assert the activity LED.
void send_bit(int bit) {
    if (bit) trigger_disk_io();   // a read/write burst lights the LED
    busy_wait(BIT_PERIOD);        // hold the symbol for one bit period
    // for '0', simply idle the disk for the period
}
```

2. **Frame and transmit.** Prepend a preamble/sync pattern so the receiver can lock onto the bit clock, then stream the payload (keys, passwords, key-logs, small files).

```
[preamble][length][payload bits ............][checksum]
```

3. **Receive and decode optically.** A photodiode or camera samples the LED brightness, thresholds it back to bits, and reframes. The authors tested remote cameras, security/CCTV cameras, smartphone cameras, drone-mounted cameras, and dedicated optical sensors; sensitive photodiodes reach the highest rates because cameras are limited by frame rate.

??? example "Reported performance (Guri et al., 2017)"
    ```
    Receiver type        approx. max bit rate
    -------------------  --------------------
    high-speed photodiode   up to ~4000 bit/s
    typical video camera    limited by frame rate (tens of bit/s)
    ```
    The paper reports up to ~4000 bit/s — described as about 10x faster than prior optical air-gap covert channels — enough to leak keys and keystroke logs quickly.

!!! warning "Caveats"
    Requires (a) code already running on the isolated host and (b) an optical receiver with line of sight to the LED. It is exfiltration-only — it does not breach the air gap inbound. Drawn blinds, relocating the chassis, or simply no sightline defeat it.

## Detection
- **Optical monitoring:** a camera or sensor aimed at server LEDs whose own analysis flags abnormally fast, structured, or sustained blink patterns inconsistent with the host's real disk workload.
- **Host telemetry:** correlate LED-driving disk I/O with expected application behavior; bursts of tiny reads/writes with no business purpose are suspicious.
- Look for processes generating high-frequency, regular storage I/O that matches a modulation cadence rather than natural access patterns.

## Mitigation
- **Physically cover or disconnect the activity LED** on machines in sensitive (air-gapped, SCIF-style) areas, or place hosts out of any external line of sight (no windows, controlled viewing angles).
- **Policy/zone controls:** prohibit cameras and recording devices near classified equipment; use window films/curtains.
- **Software countermeasures:** drivers or host agents that randomize, rate-limit, or mask the LED so it no longer tracks raw I/O timing; signal jamming by emitting random LED activity to add noise.
- General air-gap hygiene: restrict and audit what code can run on isolated hosts, since the channel presupposes a prior infection.

## References
- [Guri, Zadov, Daidakulov, Elovici — "LED-it-GO: Leaking (a lot of) Data from Air-Gapped Computers via the (small) Hard Drive LED" (DIMVA 2017), arXiv:1702.06715](https://arxiv.org/abs/1702.06715)
- See also [DiskFiltration](diskfiltration.md), [AirHopper](airhopper.md), [Brightness](brightness.md), [Ctrl-Alt-LED](ctrl-alt-led.md), and [etherLED](etherled.md).
