# GPU.zip: On the Side-Channel Implications of Hardware-Based Graphical Data Compression

> A malicious web page steals cross-origin pixels by observing the data-dependent timing of GPUs' transparent, lossless graphical-data compression.

## Mechanism

!!! note "Bug class: a software-transparent, data-dependent optimization becomes a side channel"
    Modern integrated and discrete GPUs apply **lossless graphical-data compression** to framebuffer/texture traffic to save memory bandwidth. The compression ratio (and therefore the bandwidth, DRAM traffic, and timing of a rendering operation) **depends on the actual pixel values** being processed. Crucially, this compression is *software-transparent*: it is applied automatically by the memory subsystem and cannot be disabled by the application, unlike prior compression channels (e.g. CRIME/HEIST) that leaked through software-visible compression and could be turned off.

    The security boundary broken is the **same-origin policy**. By rendering cross-origin content and measuring a value-dependent quantity (render time / channel occupancy), an attacker recovers the *content* of pixels that belong to another origin — pixels the attacker is never permitted to read. The invariant violated is "computation time must not depend on secret data": here render time depends on the compressibility of secret pixels.

## Walkthrough

??? example "High-level browser pixel-stealing flow (conceptual)"
    The paper chains three benign browser behaviors in Chrome:

    1. **Embed the victim.** A cross-origin `<iframe>` to a target site (e.g. a logged-in page) loads *with the victim's cookies* — the attacker can render it but not read it.
    2. **Amplify a single pixel.** An **SVG filter** (e.g. `feConvolveMatrix`/feComponentTransfer chains) is applied to the iframe so that the value of one target pixel determines whether large screen regions become a uniform color vs. a noisy pattern.
    3. **Measure compressibility.** Uniform regions compress well (less GPU memory traffic, faster) while noisy regions compress poorly (more traffic, slower). The page times the GPU-backed render (e.g. via `requestAnimationFrame` cadence) to distinguish the two, recovering one bit, then one pixel at a time.

    Reported proof-of-concept results recover a Wikipedia username rendered in a victim iframe with ~97% accuracy in ~30 min on an AMD Ryzen iGPU and ~98% in ~215 min on an Intel iGPU. All tested GPUs (AMD, Apple, Arm, Intel, Qualcomm integrated; one Nvidia discrete) exhibited data-dependent compression.

## Detection

- **Browser/GPU telemetry:** sustained, repetitive GPU rendering of a cross-origin iframe under SVG filters, with high-frequency `requestAnimationFrame` timing loops — an anomalous workload for a normal page.
- **Performance counters:** abnormal patterns in GPU memory-bandwidth / compression-engine activity correlated with a single tab over long durations.
- **Heuristic:** very long-lived pages performing per-frame timing of filtered cross-origin embeds; high CPU/GPU usage with no user-visible animation.
- Note: the channel is timing-based and stealthy; there is no reliable host log signature beyond resource-usage anomalies.

## Mitigation

!!! warning "No GPU-vendor microarchitectural fix at disclosure"
    As of disclosure (Sept 2023) no GPU vendor committed to disabling or randomizing the transparent compression, and Google had not committed to a browser fix.

- **Site-side (most practical):** prevent being embedded cross-origin. Serve `X-Frame-Options: DENY` / `Content-Security-Policy: frame-ancestors 'none'`, and set sensitive cookies `SameSite=Strict`/`Lax` so embedded renders carry no credentials.
- **Browser-side:** restrict SVG filters on cross-origin iframes; coarsen/limit timer resolution available to script; treat cross-origin filtered renders as tainted.
- **Why Firefox/Safari were not vulnerable in the PoC:** they did not satisfy all three preconditions (credentialed cross-origin iframe + SVG filter on it + GPU-delegated render) simultaneously.
- **Hardware (long-term):** make compression data-oblivious or expose a disable bit for security-sensitive surfaces.

## References

- [GPU.zip project page (hertzbleed.com/gpu.zip)](https://www.hertzbleed.com/gpu.zip/)
- [SecurityWeek: New GPU Side-Channel Attack Allows Malicious Websites to Steal Data](https://www.securityweek.com/new-gpu-side-channel-attack-allows-malicious-websites-to-steal-data/)
- [BleepingComputer: Modern GPUs vulnerable to new GPU.zip side-channel attack](https://www.bleepingcomputer.com/news/security/modern-gpus-vulnerable-to-new-gpuzip-side-channel-attack/)
- [Tom's Hardware: GPUs from Nvidia, AMD, Intel and others vulnerable to GPU.zip](https://www.tomshardware.com/news/psa-gpus-from-nvidia-amd-intel-and-other-vendors-vulnerable-to-pixel-stealing-gpu-zip-attack)
