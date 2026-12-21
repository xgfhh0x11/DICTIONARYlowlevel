# AIR-FI

> Turn the DDR memory bus of an air-gapped computer into a covert Wi-Fi-band (2.4 GHz) transmitter, decoded by any nearby device that exposes physical-layer Wi-Fi info.

## Mechanism

!!! note
    DDR SDRAM is clocked in the GHz range, and the memory bus radiates
    electromagnetic energy at and around its operating frequency. On many
    DDR4 modules the relevant clock harmonics land inside the **2.4 GHz ISM /
    Wi-Fi band**. The key invariant: the **intensity of emission at 2.4 GHz is
    a function of memory-bus utilization** — heavy, tightly-timed memory traffic
    raises the emanation; idle memory lowers it. Software can therefore perform
    *on-off keying (OOK)*: hammer the bus to transmit a `1`, leave it idle to
    transmit a `0`. No Wi-Fi NIC, no transmitter, no kernel privilege, and no
    special instruction is required — only ordinary memory accesses whose
    *timing* is controlled. A receiver does not even need to associate to a
    network: it samples raw signal strength / physical-layer indicators in the
    2.4 GHz band and demodulates the OOK stream.

## Walkthrough

Transmitter is unprivileged user-space code on the isolated host; receiver is
a nearby device (SDR, or a Wi-Fi chip exposing PHY layer info).

1. **Find the emission frequency.** With an SDR near the target, sweep ~2.4 GHz
   while the host alternately stresses and idles memory; the band where signal
   power tracks memory activity is the carrier.

2. **Modulate by memory activity.** OOK on the memory bus:

```c
#include <string.h>
#include <time.h>

#define BUF (16*1024*1024)   // large enough to thrash DRAM, not just cache
static char a[BUF], b[BUF];

static void busy_us(long us){ struct timespec s; clock_gettime(CLOCK_MONOTONIC,&s);
    struct timespec n; do{ memcpy(a,b,BUF); clock_gettime(CLOCK_MONOTONIC,&n);}
    while((n.tv_sec-s.tv_sec)*1000000L + (n.tv_nsec-s.tv_nsec)/1000 < us); }

static void idle_us(long us){ struct timespec t={us/1000000, (us%1000000)*1000};
    nanosleep(&t,0); }

void air_fi_send_bit(int bit){
    if (bit) busy_us(SYMBOL_US);   // saturate memory bus -> emission ON
    else     idle_us(SYMBOL_US);   // quiet bus           -> emission OFF
}
```

3. **Frame and receive.** Add a preamble + framing so the SDR can sync, then
   demodulate received 2.4 GHz power into bits.

??? example "Expected results (from the paper)"
    ```
    Carrier:    ~2.4 GHz (DDR clock harmonic, Wi-Fi band)
    Modulation: On-Off Keying via memory-bus activity
    Bit rate:   1 – 100 bit/s
    Range:      up to ~several meters (a few meters typical)
    Works from: unprivileged process, even inside a VM
    Receiver:   SDR or Wi-Fi chip exposing physical-layer signal data
    ```

## Detection

RF spectrum monitoring in the 2.4 GHz band for data-correlated emanations near
isolated hosts; anomaly detection on memory-bus utilization patterns
(sustained bursty memcpy with periodic structure).

## Mitigation

Faraday shielding / TEMPEST zoning; banning Wi-Fi-capable receivers near
secured machines; RAM electromagnetic shielding; memory-bus "jamming" via
random background memory workloads to raise the noise floor.

## References

- [AIR-FI: Generating Covert Wi-Fi Signals from Air-Gapped Computers (arXiv:2012.06884)](https://arxiv.org/abs/2012.06884)
