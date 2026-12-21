# SWAPGS (CVE-2019-1125)

> A Spectre-v1-style speculative side channel in the kernel entry path that mis-speculates whether `SWAPGS` should run, briefly using the wrong GS base for kernel memory accesses.

## Mechanism

!!! note "Bug class / invariant"
    The x86-64 `SWAPGS` instruction swaps the user `GS` base for the kernel
    `GS` base (and back) at the ring0/ring3 boundary. Kernel entry stubs decide
    *whether* to run `SWAPGS` with a conditional branch that depends on whether
    the trap came from user or kernel mode. The security invariant is that, once
    inside the kernel, `GS`-relative memory accesses resolve through the
    *kernel* per-CPU base. SWAPGS breaks this invariant **speculatively**: the
    branch predictor can steer execution down the wrong path (running or skipping
    `SWAPGS` against the architecturally-correct choice), so a `GS`-relative load
    transiently dereferences an attacker-influenced base before the misprediction
    is squashed. The transient load's effect on cache state survives, forming the
    leak. Crucially, `SWAPGS` is not a serializing instruction, so the existing
    Spectre-v1 `LFENCE` placements and KPTI did not cover this gadget.

## Walkthrough

High-level, from the public Bitdefender/Red Hat advisories (already patched):

1. On kernel entry, the swapgs stub conditionally executes `SWAPGS` based on the
   trap origin. An attacker mistrains the relevant conditional branch.
2. The CPU speculatively takes the wrong path, so subsequent `GS`-relative
   accesses use a `GS` base the attacker can influence.
3. A transient, attacker-controlled `GS`-relative load reads kernel memory; a
   dependent access encodes a secret byte into the cache.
4. After the pipeline squashes the mis-speculation, the attacker recovers the
   byte with a cache-timing probe (Flush+Reload over a probe array).

??? example "Conceptual entry-path shape"
    ```asm
    ; conceptual only — real stubs differ by kernel version
    test   <came-from-user>
    jz     .skip_swapgs        ; branch may mis-speculate
    swapgs                     ; speculatively run/skipped against the truth
    .skip_swapgs:
    mov    rax, gs:[<offset>]  ; transient load with wrong GS base
    ```

## Detection

- This is a pure speculative read with no architectural crash, so direct host
  signals are weak. Focus on detecting exploitation harnesses, not the leak.
- Watch for processes performing tight Flush+Reload/cache-timing loops paired
  with high rates of kernel entries (syscalls, faults) — high `cache-misses`,
  `IPC` anomalies in `perf`/EDR telemetry.
- Hypervisor introspection (e.g. memory-introspection products) can flag
  abnormal repeated kernel-entry training patterns.
- Verify the OS-level mitigation is actually applied (see below) — absence of
  the patch is itself the highest-signal "detection".

## Mitigation

- Apply OS vendor patches: Windows (Microsoft, 2019-07 cumulative updates) and
  Linux added serialization/`LFENCE` in the swapgs entry paths; reboot required.
- These are software fixes — there is no microcode-only mitigation. Ensure the
  kernel build includes the swapgs-gadget fix and that it is enabled.
- Defense-in-depth: KPTI, generic Spectre-v1 hardening, and keeping speculation
  barriers in entry code reduce exposure to related entry-path gadgets.

## References

- [Red Hat — CVE-2019-1125: Spectre SWAPGS gadget vulnerability](https://access.redhat.com/articles/4329821)
- [The Hacker News — SWAPGS Attack affects modern Intel CPUs](https://thehackernews.com/2019/08/swapgs-speculative-execution.html)
- [Bitdefender — Protecting Against SWAPGS Attack](https://www.bitdefender.com/en-us/blog/businessinsights/protecting-against-swapgs-attack-with-bitdefender-hypervisor-introspection)
