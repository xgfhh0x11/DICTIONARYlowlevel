# Hot Pixels: Frequency, Power, and Temperature Attacks on GPUs and Arm SoCs

> Software-readable DVFS sensors (frequency, power, temperature) leak data- and instruction-dependent state on GPUs and Arm SoCs, enabling JavaScript pixel-stealing and history sniffing in the browser.

## Mechanism

!!! note "Bug class: a hybrid (analog) side channel from data-dependent DVFS"
    Modern Arm SoCs and GPUs continuously trade off power, heat, and speed using **Dynamic Voltage and Frequency Scaling (DVFS)**. The operating point a chip selects is **data- and instruction-dependent**: different operands and instruction mixes draw different power, which changes temperature, which changes the frequency the governor selects. Each of frequency, power, and temperature is exposed to software through **internal sensors / counters** (e.g. reported clock frequency, energy counters, thermal sensors, or throttling behavior observable as timing).

    This is a **hybrid side channel**: software probes an *analog* physical property of the device. Because the measured sensor value correlates with the secret data being processed, an attacker recovers that data without ever reading it directly. Critically, this channel **bypasses traditional microarchitectural defenses** (cache partitioning, constant-time memory access) — those address cache/timing leakage, not power/thermal/frequency leakage. The same DVFS root cause underlies Hertzbleed on CPUs; Hot Pixels extends it to GPUs and Arm SoCs and shows it is reachable from sandboxed JavaScript.

## Walkthrough

??? example "High-level browser pixel-stealing flow (conceptual)"
    1. **Characterize the channel.** On the target device, build a profile mapping rendered-pixel patterns to observable frequency/throttling behavior (different colors compress/compute differently, shifting power → frequency).
    2. **Render a cross-origin target.** As in classic pixel-stealing, embed the victim in a filtered iframe so a single secret pixel controls whether a large region is uniform vs. complex.
    3. **Probe DVFS via timing.** Even without direct sensor access, run a calibrated workload whose **completion time depends on the current frequency** (which the data-dependent render perturbed). Measure that time from JavaScript.
    4. **Decode.** Map the timing distribution back to the pixel value; repeat to recover pixels, page-visit history (history sniffing), or a website fingerprint.

    The paper demonstrates JavaScript pixel-stealing and history-sniffing on **Chrome and Safari with side-channel countermeasures enabled**, plus website fingerprinting — on commodity Arm SoCs and GPUs. (Taneja, Kim, Xu, van Schaik, Genkin, Yarom; USENIX Security 2023.)

## Detection

- **Sensor-access anomaly:** unprivileged processes reading frequency/energy/thermal interfaces (e.g. `sysfs` cpufreq/hwmon nodes, GPU clock counters) at high rates.
- **In-browser:** long-lived pages running tight calibrated timing loops with no user-visible work; sustained GPU/CPU activity tied to a single filtered cross-origin embed.
- **Telemetry:** correlated bursts of DVFS state transitions / throttling events synchronized with a script's measurement cadence.
- Like other timing channels there is no clean log signature; detection relies on resource-usage and sensor-read anomalies.

## Mitigation

!!! warning "Disclosed to Google (Chrome) in March 2023; acknowledged by vendors"
    No single microcode patch removes DVFS leakage; defenses are layered.

- **Restrict sensor exposure:** remove or privilege-gate software access to fine-grained frequency, energy, and thermal sensors (OS-level; analogous to RAPL restrictions after Platypus/Hertzbleed).
- **Reduce data-dependent DVFS:** run security-sensitive code at a **fixed frequency / disable boost** during sensitive operations so the operating point no longer tracks secrets.
- **Browser hardening:** block SVG filters on cross-origin iframes, coarsen timer resolution, and limit precise self-timing primitives so JavaScript cannot resolve frequency shifts.
- **Constant-time + data-oblivious rendering** for sensitive surfaces where feasible.

## References

- [Hot Pixels — arXiv:2305.12784](https://arxiv.org/abs/2305.12784)
- [USENIX Security 2023 presentation page](https://www.usenix.org/conference/usenixsecurity23/presentation/taneja)
- [Hot Pixels paper (PDF)](https://arxiv.org/pdf/2305.12784)
- [TechXplore: 'Hot pixels' attack steals data through CPU readings](https://techxplore.com/news/2023-05-hot-pixels-cpu.html)
