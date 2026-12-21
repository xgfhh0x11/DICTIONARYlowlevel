# DrK (De-randomizing Kernel ASLR with Intel TSX)

> Use Intel TSX transactional aborts as a fault-suppressing oracle to probe which kernel pages are mapped/executable, defeating KASLR in milliseconds without any kernel memory leak.

## Mechanism

!!! note "Why it works"
    Intel **TSX** (Transactional Synchronization Extensions) lets a region of
    code between `XBEGIN`/`XEND` execute as a transaction. If a fault occurs
    inside the transaction — including a **page fault** from touching an
    unmapped or non-executable address — the transaction **aborts silently** and
    jumps to the abort handler, *without ever delivering the exception to the OS*.

    This suppression is the oracle. The invariant DrK exploits:

    - **Leak:** the **abort latency** differs depending on the page's state.
      Probing a mapped page, an unmapped page, and an executable page produces
      distinguishable timing/abort-code signatures, because the page-table walk
      and TLB behavior differ.
    - **Transmit/decode:** by issuing a probe (e.g. a load or jump to a candidate
      kernel address) inside a TSX transaction and timing the abort, the attacker
      classifies each candidate KASLR slide address as mapped/unmapped/executable.

    Because faults never reach the kernel, the probe is **silent** (no
    segfaults, no log entries) and extremely fast — DrK scans the whole kernel
    address space and recovers the slide in well under a second.

## Walkthrough

The probe wraps a candidate kernel address access in a TSX transaction:

```c
// Conceptual DrK probe (requires a TSX-capable CPU, e.g. Skylake-era).
static int probe_mapped(void *kaddr) {
    unsigned status;
    uint64_t t0 = rdtscp();
    if ((status = _xbegin()) == _XBEGIN_STARTED) {
        *(volatile char *)kaddr;   // page fault here aborts the TX silently
        _xend();
        return SLOW;               // committed: distinguish via timing
    }
    uint64_t dt = rdtscp() - t0;   // abort latency classifies the page
    return classify(dt, status);   // mapped vs unmapped vs executable
}
```

Sweeping the candidate KASLR base offsets and classifying each gives the slide.

??? example "Expected timing classes (conceptual)"
    ```text
    unmapped page :  ~180 cycles (fast abort)
    mapped page   :  ~215 cycles
    executable    :  ~226 cycles
    -> distinct clusters de-randomize the kernel layout
    ```

## Mitigation

- Disabling TSX removes the oracle (later microcode also disabled TSX on many
  parts for unrelated reasons).
- Finer-grained KASLR / function-granular randomization raises the cost.
- See [FLARE-targeted KASLR breaks](flare-targeted-kaslr-breaks.md) for the
  generic mapping-indistinguishability defense class.

## References

- [Breaking Kernel Address Space Layout Randomization with Intel TSX (CCS 2016, paper PDF)](https://taesoo.kim/pubs/2016/jang:drk-bh.pdf)
- [DrK / Microsoft Research publication page](https://www.microsoft.com/en-us/research/publication/breaking-kernel-address-space-layout-randomization-with-intel-tsx/)
