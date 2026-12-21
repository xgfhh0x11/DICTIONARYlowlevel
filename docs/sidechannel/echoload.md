# EchoLoad

> Distinguish a stalled load from a transiently-executed (but zeroed) illegal load to detect physically-backed kernel addresses, breaking KASLR even on Meltdown/MDS-resistant CPUs and from JavaScript.

## Mechanism

!!! note "Why it works"
    On recent Intel cores with **hardware Meltdown mitigations** (e.g. Cascade
    Lake), an illegal load to a *present, privileged* address no longer leaks the
    real value — the data is **zeroed out**. But the load is **still transiently
    executed**: it does not stall the pipeline. By contrast, a load to a
    **non-present** address causes the CPU to **stall** while the page-table walk
    resolves the fault.

    EchoLoad exploits exactly that asymmetry:

    - **Leak:** a transiently executed (zeroed) load completes quickly and lets a
      dependent instruction encode into the cache; a *non-present* load stalls,
      so the dependent instruction does **not** execute transiently.
    - **Transmit/decode:** the dependent instruction touches a probe line;
      timing that line ([Flush+Reload](flush-reload.md)) reveals whether the load
      was *physically backed* (mapped) or not — a per-address mapped/unmapped
      oracle.

    Sweeping candidate kernel addresses classifies the KASLR layout. Because
    EchoLoad only needs **plain memory loads** (no exotic instruction), it runs
    in highly restricted environments — SGX, and even **JavaScript** — and breaks
    KASLR on Cascade Lake in tens of microseconds.

## Walkthrough

The probe issues a dependent load behind a (suppressed) illegal access and times
the covert-channel line:

```c
// Conceptual EchoLoad probe (transient; needs fault suppression / TSX or signal).
flush(probe);
TRANSIENT {
    char v = *(volatile char *)kernel_candidate; // zeroed if mapped, stalls if not
    (void)probe[v * 4096];                        // only runs if load didn't stall
}
uint64_t t = reload_time(&probe[0]);             // fast => candidate is mapped
```

Iterating over the KASLR base candidates and recording which produce a fast
reload yields the kernel base / slide.

??? example "Expected behavior (conceptual)"
    ```text
    mapped (physically-backed) addr : probe[0] reloads FAST  (transient ran)
    unmapped addr                   : probe[0] reloads SLOW  (load stalled)
    KASLR slide recovered in ~40 us on Cascade Lake
    ```

## Mitigation

- **FLARE** (proposed in the same paper) maps unused kernel addresses to a
  reserved page and mirrors neighboring permission bits so mapped and unmapped
  kernel memory become indistinguishable — see
  [FLARE-targeted KASLR breaks](flare-targeted-kaslr-breaks.md).
- Stronger KASLR entropy alone does not help; the oracle is per-address.

## References

- [KASLR: Break It, Fix It, Repeat (ASIA CCS 2020, paper PDF)](https://www.cc0x1f.net/publications/kaslr.pdf)
- [KASLR: Break It, Fix It, Repeat — ACM DL](https://dl.acm.org/doi/abs/10.1145/3320269.3384747)
