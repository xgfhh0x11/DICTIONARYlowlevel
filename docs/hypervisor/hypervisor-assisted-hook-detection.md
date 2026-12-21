# Hypervisor-assisted hook detection (split-view inconsistency)

> Detecting EPT/altp2m stealth hooks from inside the guest by exposing the divergence between what a page *reads as* and what it *executes as*, or by timing the VM-exits that a split view incurs.

## Mechanism

!!! note
    EPT-based stealth hooks rely on the fact that an EPT (Intel) or NPT (AMD)
    leaf entry carries independent **Read**, **Write**, and **Execute** permission
    bits over a guest-physical frame (see [EPT split](ept-split.md)). The host keeps
    two machine frames for one GFN: a *clean* frame (original bytes, served to
    reads) and a *hooked* frame (e.g. `0xCC`/`int3` or a JMP detour, served to
    instruction fetches). Because the second-level translation owns these bits, an
    in-guest reader of the hooked address sees the clean bytes, while the CPU
    fetches and executes the hooked bytes. That asymmetry — *code-read vs.
    code-exec inconsistency* — is invisible to ordinary memory integrity checks but
    is the very property a detector tries to surface.

A guest cannot read EPT state directly. Detection therefore works indirectly, by
constructing a situation where the split *view* or the *cost* of maintaining it
becomes observable: either provoking a read/exec divergence the hypervisor failed
to keep consistent, or measuring the extra VM-exits the split introduces.

## Walkthrough

Three public detection strategies (from momo5502's analysis), in increasing
robustness:

1. **Write-to-padding (split-consistency) check.** Many hook engines mark the
   clean page read/write and the hooked page execute-only, and only ever
   *propagate the hook* into the hooked frame — they do not propagate *guest
   writes* into it. A detector writes a sentinel into unused padding (the `0xCC`
   alignment bytes between functions), then arranges for that byte to be executed
   or otherwise reflected. If the write lands in the clean frame but execution
   pulls from a stale hooked frame, the divergence betrays a split.

   !!! warning
       This "relies on bad or lazy implementation" — a correct engine mirrors
       writes into both frames (or single-steps the write against the clean page),
       defeating the check.

2. **RDTSC timing check.** Every fetch of a hooked, execute-trapped page (or every
   read of a split page that flips permissions) costs a VM-exit. The detector
   times, with `rdtsc`/`rdtscp`, a loop that *reads* instruction bytes against a
   loop that *alternates reads and executes* of the same page:

   ```c
   uint64_t t0 = __rdtscp(&aux);
   for (i = 0; i < N; ++i) { read_page(target); }    // baseline
   uint64_t t1 = __rdtscp(&aux);
   for (i = 0; i < N; ++i) { exec_then_read(target); }// provokes exits
   uint64_t t2 = __rdtscp(&aux);
   ```

   On unhooked memory the two phases differ by roughly **2x**; on an EPT-hooked
   page the divergence is reported as "more than a factor of 10, even 100" because
   of VM-exit and page-swap overhead.

   !!! warning
       `rdtsc` itself can be virtualized: a hypervisor can subtract the cycles it
       spent in the VM-exit handler so the guest's delta looks normal. Pure
       timestamp checks are therefore not authoritative.

3. **Thread-race (cross-core) timing.** To dodge a lying `rdtsc`, two synchronized
   threads are pinned to different physical cores: one increments a shared counter
   as a software clock while the other executes the measured operation. The counter
   value at completion is the time measure. Because the clock lives on a separate
   core, the hypervisor cannot easily rewind it; momo5502 notes this is "definitely
   not trivial to mitigate."

Expected observable: a baseline page and a hooked page that test identically under
plain reads but diverge sharply under read/exec alternation or cross-core timing.

## Detection

This *is* a detection technique. Conversely, a hypervisor can fingerprint these
detectors: tight `rdtsc`/counter loops over a small code window, or repeated writes
to function padding, are characteristic of a guest probing for split views.

## Mitigation

- For a defensive monitor, propagate guest writes into both frames (or trap writes
  and serve them against the clean page) so the write-check never diverges.
- Normalize timing where possible (subtract exit cost from virtualized `rdtsc`),
  but accept that cross-core counter races and APERF/IET-style instruction-time
  measurements cannot be perfectly hidden — perfect stealth against a determined
  guest is not achievable.

## References

- Maurice Heumann (momo5502), "Detecting Hypervisor-assisted Hooking" — <https://momo5502.com/posts/2022-05-02-detecting-hypervisor-assisted-hooking/>
- secret club, "Hypervisors for Memory Introspection and Reverse Engineering" — <https://secret.club/2025/06/02/hypervisors-for-memory-introspection-and-reverse-engineering.html>
