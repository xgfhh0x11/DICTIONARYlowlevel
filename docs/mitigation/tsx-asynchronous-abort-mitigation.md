# TSX Asynchronous Abort mitigation

> TAA (CVE-2019-11135) is an MDS-class transient-execution leak via aborted Intel TSX transactions; it is mitigated by clearing CPU buffers with VERW or by disabling TSX.

## Mechanism

Intel TSX (Transactional Synchronization Extensions) lets a region of memory
operations execute as an atomic transaction. When a transaction must be aborted
asynchronously (for example due to a conflicting memory access or a fault
condition), instructions inside the transactional region may have already
executed *transiently* and read data forwarded from internal CPU buffers — the
store buffer, fill buffers, and load-port writeback paths. Those forwarded values
can be stale and belong to another context. Because the transaction is discarded,
the architectural state is rolled back, but the transient loads leave a
microarchitectural footprint (e.g. in the cache) that an attacker decodes with a
covert channel.

!!! note "Why it works / why the fix works"
    TAA samples the **same internal buffers as MDS** (store buffer, fill buffer,
    load-port data). The leak happens during the transient window before an
    asynchronous abort retires. The mitigation overwrites those buffers with
    known-safe data on every privilege transition: the `VERW` instruction, on
    microcode that reports the `MD_CLEAR` CPUID feature, is repurposed to flush
    these buffers. After a `VERW` the buffers hold attacker-irrelevant data, so a
    subsequent transient sample leaks nothing useful. The alternative is to remove
    the leak primitive entirely by **disabling TSX** (via `IA32_TSX_CTRL`), so no
    transaction can abort and forward stale data.

## Walkthrough

Linux exposes the per-CPU vulnerability and chosen mitigation through sysfs:

```console
$ cat /sys/devices/system/cpu/vulnerabilities/tsx_async_abort
Mitigation: Clear CPU buffers; SMT vulnerable
```

Possible status strings reported by the kernel:

```text
Not affected
Vulnerable
Vulnerable: Clear CPU buffers attempted, no microcode
Mitigation: Clear CPU buffers
Mitigation: TSX disabled
```

Relevant kernel boot parameters:

```text
tsx={on|off|auto}
    off  - disable TSX (default on affected CPUs)
    on   - force TSX enabled
    auto - disable TSX if TAA present, otherwise enable

tsx_async_abort={off|full|full,nosmt}
    off       - disable TAA mitigation
    full      - clear CPU buffers on ring transitions / VM entries
    full,nosmt- full mitigation plus disable SMT on affected CPUs with TSX on
```

??? example "Two mitigation paths the kernel may take"
    - **Clear CPU buffers** — TSX stays enabled; the kernel issues `VERW`
      (using `MD_CLEAR` microcode) before returning to user mode and on VM entry,
      flushing the leakable buffers. Cross-thread leakage via SMT can remain.
    - **TSX disabled** — The kernel sets the `IA32_TSX_CTRL` MSR
      (RTM_DISABLE) to turn TSX off; with no transactions there is no TAA, and the
      status reports `Mitigation: TSX disabled`.

!!! warning "SMT / hyperthreading caveat"
    With only buffer-clearing (TSX still enabled), a sibling hyperthread can still
    sample buffers in the window between clears, so cross-thread attacks remain
    possible. Use `tsx_async_abort=full,nosmt` or disable TSX to close that gap.

!!! note "Relationship to MDS"
    If `IA32_ARCH_CAPABILITIES.MDS_NO == 0` (CPU already needs software MDS
    mitigations), the existing MDS buffer-clear also covers TAA. TAA carries its
    own CVE (CVE-2019-11135) because it reaches the same buffers through a
    different mechanism (TSX abort) than the original MDS variants.

## Detection

- Read `/sys/devices/system/cpu/vulnerabilities/tsx_async_abort` to confirm the
  active mitigation on a given host.
- On hypervisors, ensure `IA32_TSX_CTRL[RTM_DISABLE]` is set for untrusted guests
  so a guest cannot use TSX even if not enumerated to it.

## Mitigation

This *is* the mitigation page; residual risk:

- **Performance vs. coverage** — keeping TSX enabled with VERW clearing preserves
  TSX functionality but leaves the SMT cross-thread surface unless SMT is disabled.
- **Microcode dependency** — without `MD_CLEAR`-capable microcode, the kernel may
  report buffers cleared but cannot guarantee it; status shows
  `Vulnerable: Clear CPU buffers attempted, no microcode`.
- **Related buffer-clear mitigations** — see [mds-buffer-clear](mds-buffer-clear.md),
  [microcode-mitigations](microcode-mitigations.md), and the related transient-execution
  flush primitives [l1d-cache-flush](l1d-cache-flush.md).

## References

- Intel, "Intel TSX Asynchronous Abort / CVE-2019-11135 / INTEL-SA-00270" — https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/intel-tsx-asynchronous-abort.html
- Linux kernel docs, "TAA - TSX Asynchronous Abort" (admin-guide/hw-vuln) — https://www.infradead.org/~mchehab/kernel_docs/admin-guide/hw-vuln/tsx_async_abort.html
- Red Hat, "CVE-2019-11135 - TSX Asynchronous Abort" — https://access.redhat.com/articles/tsx-asynchronousabort
