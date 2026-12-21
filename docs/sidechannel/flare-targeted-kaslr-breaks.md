# FLARE-targeted KASLR breaks

> The class of microarchitectural KASLR breaks that distinguish *mapped/used* from *unmapped/unused* kernel pages via timing — the very property FLARE is designed to erase.

## Mechanism

!!! note "Why it works"
    Most microarchitectural KASLR breaks share one root invariant: from
    unprivileged code, a CPU **behaves differently for a kernel address that is
    mapped (physically backed) than for one that is not**, and that difference is
    timing-observable. The kernel image lives at exactly one randomized slide, so
    finding which candidate addresses are "used" reveals the slide.

    Members of this class include the prefetch side channel, TSX-abort probing
    ([DrK](drk.md)), and load-stall vs. transient-load probing
    ([EchoLoad](echoload.md)). All of them are **targeted by FLARE**, the generic
    defense from *KASLR: Break It, Fix It, Repeat*:

    - The leak in every case is the **used/unused distinguishability** of kernel
      pages (translation cached vs. not, fault delivered vs. suppressed, load
      stalls vs. proceeds).
    - **FLARE's countermeasure:** map all otherwise-unused kernel addresses to a
      single **reserved dummy page** and **mirror the permission bits** of their
      neighbors, so that *every* probed kernel address looks mapped with
      consistent permissions — collapsing the timing signal that the breaks rely
      on.

    This atom is best understood as the **defended-against attack surface**: any
    side channel whose oracle is "is this kernel page used?" falls in scope.

## Walkthrough

The shared probe shape across the class is "perturb, access a kernel candidate,
measure":

```c
// Generic used/unused oracle (instantiated differently per attack).
int kernel_page_used(void *candidate) {
    prepare_channel();               // flush / set up TSX / fault suppression
    probe_kernel_address(candidate); // prefetch, TSX-load, or transient load
    return measure() < THRESHOLD;    // fast/abort-class => mapped (used)
}

// Sweep KASLR base candidates; the contiguous "used" region == kernel image.
for (uint64_t base = KBASE_MIN; base <= KBASE_MAX; base += KSTEP)
    if (kernel_page_used((void*)base)) record_slide(base);
```

With FLARE applied, `kernel_page_used()` returns "used" for **all** candidates,
so the sweep yields no information.

??? example "Effect of FLARE (conceptual)"
    ```text
    without FLARE: used=[....XXXXXXXX....]  <- kernel image stands out
    with FLARE:    used=[XXXXXXXXXXXXXXXX]  <- everything looks mapped
    ```

## Mitigation

- **FLARE**: reserved-page mapping + mirrored permission bits, negligible
  overhead, neutralizes the whole "used vs. unused" oracle class.
- Removing specific oracles (disable TSX, restrict prefetch/timers) helps but is
  per-attack rather than generic.

## References

- [KASLR: Break It, Fix It, Repeat (ASIA CCS 2020, paper PDF)](https://www.cc0x1f.net/publications/kaslr.pdf)
- [KASLR: Break It, Fix It, Repeat — ACM DL](https://dl.acm.org/doi/abs/10.1145/3320269.3384747)
