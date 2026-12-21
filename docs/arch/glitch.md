# GLitch

> Remote Rowhammer from a malicious web page on ARM Android: use WebGL's GPU to time DRAM accesses (a side channel for finding aggressors) and to drive fast double-sided hammering — pwning the browser with no software bug.

## Mechanism

!!! note "The GPU gives both a precise timer and fast uncached access"
    On mobile, software Rowhammer from JavaScript is hard: CPU timers are coarse
    and there is no `clflush`. GLitch (the "Grand Pwning Unit" work) offloads the
    attack to the **integrated GPU** through **WebGL**. WebGL exposed a
    high-precision timer (the `EXT_DISJOINT_TIMER_QUERY` extension /
    `WebGLSync`), which is precise enough to distinguish cached from uncached
    DRAM accesses — a side channel for locating same-bank rows and building
    contention/eviction. The GPU's memory access path also lets the attacker
    issue accesses fast enough, without CPU caching in the way, to perform
    **double-sided** hammering on adjacent rows.

    Combining the timing side channel (to find aggressor rows) with GPU-driven
    hammering (to flip bits) yields a **remote** Rowhammer exploit delivered
    entirely from a website — the first remote Rowhammer on ARM Android.

GLitch is the GPU-accelerated, browser-delivered cousin of
[Rowhammer.js](rowhammer-js.md) and [Drammer](drammer.md), and relies on the same
[double-sided](double-sided-rowhammer.md) hammering idea.

## Walkthrough

**1. Build a GPU timing primitive.** From WebGL, use the timer extension /
`WebGLSync` to measure access latencies and distinguish cache vs DRAM.

```javascript
// conceptual: WebGL high-resolution timing via timer queries / sync objects
ext = gl.getExtension('EXT_DISJOINT_TIMER_QUERY');
// measure access latency to classify cached vs uncached lines
```

**2. Locate same-bank rows / build eviction.** Use the side channel to find
addresses that contend in the same DRAM bank and to evict cache lines (no
`clflush` on ARM/JS).

**3. Double-sided hammer via the GPU.** Drive rapid accesses to the two rows
bracketing a victim row to flip bits, then exploit the flip for code execution.

??? example "Reported result"
    ```text
    delivery:  malicious website (no app, no permission, no software CVE)
    target:    ARM Android integrated GPU via WebGL
    outcome:   remote bit flips -> browser compromise in ~2 minutes
    ```

!!! warning "Browser vendors removed the timer primitive"
    The attack hinges on a high-precision WebGL timer. After disclosure both
    Chrome and Firefox **disabled `EXT_DISJOINT_TIMER_QUERY`** and redesigned
    `WebGLSync` to avoid exposing high-precision timing, removing the side
    channel.

## Detection

- Web content requesting the disjoint-timer-query extension and issuing tight
  GPU timing loops is anomalous.

## Mitigation

- **Remove high-precision timers from web APIs** (done by Chrome/Firefox).
- **TRR / increased refresh / ECC** at the DRAM level to deny or correct flips.

## References

- Frigo, Giuffrida, Bos, Razavi. *Grand Pwning Unit: Accelerating Microarchitectural Attacks with the GPU.* IEEE S&P 2018 — <https://download.vusec.net/papers/glitch_sp18.pdf>
- VUSec. *GLitch.* — <https://www.vusec.net/projects/glitch/>
- CERT VU#283803 — <https://www.kb.cert.org/vuls/id/283803>
