# BitWhisper

> Bridge two adjacent air-gapped computers by modulating CPU/GPU heat and reading it back through on-board thermal sensors, forming a bidirectional covert channel.

## Mechanism

!!! note
    Every PC dissipates heat as a function of compute load, and every
    motherboard has built-in **temperature sensors** (CPU, GPU, chassis). The
    invariant: a computer can **raise its own temperature on demand** by
    spinning up busy loops on the CPU/GPU, and a *second* computer sitting
    centimeters away will register a measurable rise on its own thermal
    sensors as the heat conducts/radiates across the gap. Because both
    machines can both *generate* heat and *read* their sensors, the channel is
    **bidirectional**: machine A heats up to send a `1`, idles to send a `0`,
    while machine B polls its thermal sensors and thresholds the temperature to
    decode — and vice versa. The cost is bandwidth: thermal mass makes the
    channel extremely slow, but it needs **no network, no peripherals, and no
    special hardware** — just two compromised hosts placed side by side (as is
    common, e.g. an internet-connected PC next to an air-gapped one).

## Walkthrough

```c
// Transmitter: heat to send 1, idle to send 0. Symbol period is minutes.
#include <pthread.h>
static volatile int heating;
void *burn(void *_) { while (1) if (heating) { volatile double x=0;
    for (long i=0;i<100000000L;i++) x+=i*1.000001; } else usleep(1000); }

void send_bit(int bit) {
    heating = bit;          // CPU-bound spin raises die temperature
    sleep(SYMBOL_SECONDS);  // hold long enough for the neighbor to sense it
    heating = 0;
}
```

```c
// Receiver: poll a thermal sensor and threshold against a moving baseline.
int recv_bit(void) {
    double t = read_temp("/sys/class/thermal/thermal_zone0/temp") / 1000.0;
    return (t - baseline) > DELTA_C ? 1 : 0;   // sustained rise => bit '1'
}
```

??? example "Expected results (from the paper)"
    ```
    Channel:    thermal (CPU/GPU heat -> motherboard temp sensors)
    Direction:  bidirectional
    Distance:   up to ~40 cm between the two computers
    Bit rate:   ~1 – 8 bits per hour
    Use:        exchange small payloads / commands, e.g. passwords, keys
    ```
    Slow, but enough to pair an air-gapped host with an adjacent
    internet-facing one and trickle out keys or trickle in commands.

## Detection

Correlate thermal-sensor readings with local compute load; alert on
temperature oscillations that track a neighboring machine; monitor for
sustained, periodic CPU-bound activity with no functional purpose.

## Mitigation

Physical separation (the channel dies past tens of cm); thermal isolation /
spacing in racks; restrict thermal-sensor access; randomized background
thermal load to mask the signal.

## References

- [BitWhisper: Covert Signaling Channel between Air-Gapped Computers Using Thermal Manipulations (arXiv:1503.07919)](https://arxiv.org/abs/1503.07919)
