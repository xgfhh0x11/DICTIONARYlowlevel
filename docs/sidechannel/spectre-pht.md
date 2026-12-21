# Spectre-PHT (Variant 1, CVE-2017-5753)

> Bounds Check Bypass: by mistraining the conditional-branch predictor (Pattern History Table), an attacker makes a victim speculatively execute past a failed bounds check, reading out-of-bounds memory through a cache covert channel.

## Mechanism

!!! note "Bug class / invariant crossed"
    Conditional-branch direction is predicted from a **Pattern History Table
    (PHT)** that records recent taken/not-taken outcomes. An attacker first
    primes the PHT so a guarded branch — e.g. an `if (x < array1_size)` bounds
    check — is predicted *taken* (in bounds). They then supply an
    out-of-bounds index `x`. The core speculatively executes the in-bounds path
    **before the comparison resolves**, performing `array1[x]` past the array
    and using that secret byte to index a second probe array. When the branch
    finally resolves as mispredicted, architectural state is rolled back, but
    the secret-dependent line brought into cache persists. The invariant broken
    is that a **software safety check no longer bounds the data actually
    accessed during speculation** — indeed, as the Spectre authors note, the
    safety check itself becomes part of the attack surface. Canella et al.
    classify this as *Spectre-PHT* in their systematization of transient
    execution attacks.

## Walkthrough

High-level, from Kocher et al. (spectreattack.com) and Canella et al.,
*A Systematic Evaluation of Transient Execution Attacks and Defenses* (USENIX
Security 2019).

??? example "Conceptual reproduction"
    The canonical victim snippet:

    ```c
    if (x < array1_size)
        y = array2[ array1[x] * 256 ];
    ```

    1. **Train the PHT.** Call the gadget many times with in-bounds `x` so the
       branch predictor learns "taken / in-bounds."
    2. **Flush the channel.** Evict `array2` from cache
       (see [Flush+Reload](flush-reload.md)).
    3. **Mis-speculate.** Call once with an out-of-bounds `x`. The core
       speculatively computes `array1[x]` (a secret byte) and uses it to load a
       specific `array2` line before the bounds check resolves.
    4. **Recover.** Time accesses across `array2`; the fast (cached) line
       reveals the secret byte's value. Repeat across offsets to dump memory.

## Detection

!!! warning "Signals are indirect"
    - **Exposure inventory:** on Linux read
      `/sys/devices/system/cpu/vulnerabilities/spectre_v1`, which reports
      whether sanitization / usercopy / swapgs barriers are in place.
    - **Static gadget hunting:** scan binaries/kernels for the
      bounds-check-then-array-index pattern (the basis of tools like those that
      find Spectre-PHT gadgets); presence of unhardened gadgets is the real
      risk surface.
    - **Behavioral heuristics:** untrusted code running tight self-timed loops
      that repeatedly hit a single guarded accessor with boundary-adjacent
      indices is suspicious, though not conclusive.
    - As with all Spectre variants, a single transient read leaves no
      architectural log; detection is statistical.

## Mitigation

- **Speculation-blocking accessors.** Insert a data-dependent barrier between
  the check and the access — `array_index_nospec()` on Linux clamps the index
  in the speculative window; `barrier_nospec()` / `LFENCE` (x86) and `CSDB`
  (Arm) serialize speculation in copy-from-user paths.
- **Site-by-site hardening.** Variant 1 has no blanket microcode fix; vulnerable
  bounds-checked gadgets must be identified and individually patched.
- **Sandbox / process isolation** so a leaked byte cannot cross a security
  domain, plus reduced timer resolution to weaken the cache channel.
- Keep kernels and language runtimes (which apply nospec macros and barriers)
  up to date; verify status via the sysfs file above.

## References

- [Spectre Attack — official site (Kocher et al., CVE-2017-5753)](https://spectreattack.com/)
- [Canella et al. — A Systematic Evaluation of Transient Execution Attacks and Defenses (arXiv:1811.05441)](https://arxiv.org/abs/1811.05441)
- [Linux kernel — Spectre Side Channels documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
