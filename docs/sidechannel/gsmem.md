# GSMem

> Exfiltrate data from an air-gapped computer to a nearby (rooted) mobile phone by modulating data onto GSM-band radio waves leaked from the multi-channel memory bus.

## Mechanism

!!! note "Why it works"
    Every time a CPU drives data across the system bus to RAM, the bus traces
    act as unintentional antennas and radiate electromagnetic energy. On
    multi-channel memory systems, several memory channels switch in concert,
    and the aggregate emission has measurable spectral power in the **GSM
    cellular bands (roughly 850–900 MHz)** — the same bands a stock mobile
    phone's baseband already listens on.

    GSMem (Guri et al., USENIX Security 2015) turns that incidental leakage
    into a deliberate covert transmitter without any radio hardware:

    - **Carrier:** by hammering the memory bus with a tight loop of wide
      SIMD writes, the malware concentrates emission energy near a chosen GSM
      frequency. The paper uses the x86 streaming-store instruction
      **`MOVNTDQ`** (a non-temporal 128-bit move) to force traffic straight to
      memory, bypassing the cache so the bus actually toggles.
    - **Modulation:** the channel is keyed with **binary amplitude-shift
      keying (B-ASK)**. To send a `1`, the loop transfers data and raises bus
      emission; to send a `0`, it idles and the emission drops. The receiver
      sees an on/off amplitude pattern.
    - **Receiver:** a nearby mobile phone running a small "GSMem-Receiver"
      reads the raw baseband signal-strength (RSSI-like) samples and decodes
      the amplitude pattern back into bits. The strongest results use a phone
      with modified/rooted baseband firmware, though even a stock low-end
      phone can act as the receiver.

    Because the channel is *amplitude on a cellular frequency*, it crosses the
    air gap and slips past the assumption that "the room has no Wi-Fi, no
    Bluetooth, and no network cable, so nothing can get out."

## Walkthrough

The transmitter is a userspace loop on the isolated machine; no special
privileges or peripherals are required. Conceptually:

```c
// Conceptual GSMem transmitter (illustrative, x86-64).
// '1' bit -> drive the memory bus hard (high emission)
// '0' bit -> stay idle (low emission)
#include <emmintrin.h>

void send_bit(int bit, volatile char *buf, size_t len) {
    if (bit) {
        // Saturate the multi-channel memory bus with non-temporal stores
        // so the data path -- not the cache -- actually toggles.
        for (size_t i = 0; i < len; i += 16)
            _mm_stream_si128((__m128i *)(buf + i), _mm_set1_epi8(0xFF)); // MOVNTDQ
    } else {
        nanosleep(/* one bit period of silence */, NULL);
    }
}
```

The receiver runs on the phone and samples baseband signal strength, then
thresholds it into the B-ASK symbol stream:

```text
[GSMem-Receiver]  tuned to ~800-900 MHz GSM band
sample RSSI ........ ▁▁▇▇▁▇▁▁▇▇▇▁  -> 0 0 1 1 0 1 0 0 1 1 1 0
threshold + clock recovery -> bytes -> "PASSWORD: ..."
```

??? example "Reported results (from the paper)"
    ```text
    Effective bit rate:        1 - 2 bits/sec
    Range, standard phone:     1 - 5.5 meters
    Range, dedicated receiver: > 30 meters
    Carrier band:              GSM 850 / 900 MHz
    Payload examples:          identifiers, passwords, encryption keys
                               (small secrets exfiltrated within minutes)
    ```

!!! warning
    The throughput is very low (1–2 bps), so GSMem is a credential/key
    *trickle* channel, not a bulk exfiltration path. It also presumes the
    target machine is already infected and a compromised/cooperating phone is
    within a few meters — the air gap is the only barrier it defeats.

## Detection

- **Radio monitoring:** a spectrum analyzer or SDR watching the GSM bands near
  protected machines can flag the characteristic periodic ASK pattern that
  ordinary memory activity does not produce.
- **Host behavior:** sustained tight loops of non-temporal stores with no
  legitimate workload are anomalous and can be caught by performance-counter
  or behavioral monitoring.

## Mitigation

- **Zone separation / "red-black" physical distance:** the paper's main
  countermeasure is enforcing a keep-out radius so no receiver (or phone) is
  within emission range of sensitive equipment.
- **Faraday shielding / TEMPEST enclosures** around the host or the room
  attenuate the leaked carrier.
- **Ban personal cell phones** from secure areas — the receiver is the weak
  link, and policy controls on phones remove the channel's far end.
- **Signal jamming / noise** injected in the relevant bands raises the noise
  floor above the weak B-ASK signal.

## References

- [GSMem: Data Exfiltration from Air-Gapped Computers over GSM Frequencies — USENIX Security 2015 (Guri et al.)](https://www.usenix.org/conference/usenixsecurity15/technical-sessions/presentation/guri)
- [GSMem paper (Semantic Scholar)](https://www.semanticscholar.org/paper/GSMem:-Data-Exfiltration-from-Air-Gapped-Computers-Guri-Kachlon/9610afd9c8f3d97b4b952b2e34ab8d0482739939)
