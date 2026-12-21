# NPT-hook detection via single-step redirection

> Detecting an NPT/EPT-based stealth hook by forcing the read view and execute view of a code page to disagree — single-step through the suspected page and observe execution being redirected to bytes that differ from what a plain read returns, or measure the extra VM-exit latency the redirection costs.

## Mechanism

!!! note
    An [NPT-based hook](npt-based-hooking.md) (or Intel
    [EPT-based stealth hook](ept-based-stealth-hooking.md)) relies on one
    asymmetry: the page **reads** as the original bytes but **executes** as the
    hooked copy, because SLAT serves fetch and read from different physical frames.
    That asymmetry is exactly what a detector can provoke. If you can compare "what
    this page executes" against "what this page reads," a divergence proves a
    fetch/read split that does not exist on un-hooked memory.

    The redirection is also not free: each execute fault, permission toggle, and
    single-step replay is a VM-exit. So even without reading the bytes, **timing** the
    suspect region (e.g. `RDTSC` around a call into it) reveals the hook's overhead
    versus a known-clean page. The invariant the detector leans on: a hypervisor that
    must redirect or single-step a page cannot make that page behave *identically* to
    native in both content and latency.

## Walkthrough

Public reference: Maurice Heumann, "Detecting Hypervisor-assisted Hooking," plus the
secret.club introspection writeup. Conceptual probes:

1. **Content divergence:** read the suspected page's bytes, then arrange to observe
   the bytes actually executed at the same address (e.g. via your own controlled
   single-step / debug exception flow). If executed bytes != read bytes, a hook is
   present.
2. **Timing probe:** baseline `RDTSC` cycle counts for a call into a known-clean code
   page, then the same for the suspected hooked function. Persisting extra cycles
   (from the NPT fault + single-step replay) flags redirection:
   ```
   t0 = rdtsc(); call clean_stub();    dt_clean = rdtsc() - t0;
   t0 = rdtsc(); call suspect_func();  dt_suspect = rdtsc() - t0;
   # dt_suspect >> dt_clean  => candidate hook
   ```
3. Corroborate with single-step behavior: a page that re-faults / behaves oddly under
   single-stepping at one specific address is consistent with the hook's
   instruction-replay path.

Expected observable: hooked pages show read/execute content mismatch and/or a
repeatable latency premium; clean pages do not.

!!! warning
    Timing is noisy — use many samples, fixed CPU affinity, and a known-clean
    baseline. A sophisticated hook may try to normalize timing; content divergence is
    the stronger signal.

## Detection

This *is* a detection technique. As a counter-detection note, hypervisors aware of
such probes may try to hide latency or serve consistent bytes, so combine multiple
signals (content + timing + single-step anomalies).

## Mitigation

- Defenders/AV: incorporate read-vs-execute content checks and timing baselines into
  integrity tooling to surface SLAT hooks.
- Hypervisor authors who must remain undetected face a fundamental cost: redirection
  and single-stepping leave timing residue that cannot be fully erased.

## References

- Maurice Heumann — "Detecting Hypervisor-assisted Hooking."
  https://momo5502.com/posts/2022-05-02-detecting-hypervisor-assisted-hooking/
- secret.club — "Hypervisors for Memory Introspection and Reverse Engineering."
  https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html
