# Spectre v1 ASLR/Memory Disclosure (bounds-check bypass leak)

> Spectre v1 (CVE-2017-5753) mistrains a conditional branch so the CPU speculatively performs an out-of-bounds array access, then exfiltrates the speculatively-read byte through a cache side channel — disclosing memory contents and pointer values that defeat (K)ASLR.

## Mechanism

!!! note
    Conceptual: WHY it works, the invariant/theory.

    Spectre Variant 1, "Bounds Check Bypass," abuses the gap between when a CPU
    *speculates* past a conditional branch and when it *resolves* that branch.
    Consider the canonical victim gadget:

    ```c
    if (x < array1_size)              /* bounds check */
        y = array2[array1[x] * 4096]; /* dependent, attacker-influenced load */
    ```

    The attacker first **mistrains** the branch predictor by calling the gadget
    many times with in-bounds `x`, so the predictor learns the branch is taken.
    Then they invoke it with an out-of-bounds `x`. While the CPU waits for
    `array1_size` (often deliberately evicted from cache) to resolve, it
    *speculatively* predicts "taken" and executes the body with the malicious
    `x`. `array1[x]` reads a secret byte from outside the array; that byte then
    indexes `array2`, pulling a *secret-dependent* cacheline into the cache. The
    architectural state is rolled back when the misprediction is detected — but
    the **cache footprint is not**. A FLUSH+RELOAD probe over `array2`
    afterwards times which line is now fast, revealing the secret byte.

    The leak is not limited to data bytes: by aiming the speculative read at
    pointers, return addresses, or known-format kernel structures, the attacker
    recovers *addresses*, which **derandomizes ASLR/KASLR**. Speculation-based
    probing can also be used to test guesses about where code or data are mapped
    (a code-region derandomization primitive), because a correct guess produces
    a measurable speculative side effect and a wrong one does not.

    The crucial invariant Spectre breaks: a bounds check on the *architectural*
    path does **not** constrain the *speculative* path. Any conditional that
    guards a dependent, attacker-influenced memory access is a candidate gadget.

## Walkthrough

Check the kernel's view of the vulnerability and active mitigation:

```console
$ cat /sys/devices/system/cpu/vulnerabilities/spectre_v1
Mitigation: usercopy/swapgs barriers and __user pointer sanitization
```

The Linux mitigation is **not** a blanket fence; it annotates vulnerable sites:

- `array_index_nospec(index, size)` clamps a user-controlled index so that, even
  speculatively, an out-of-bounds `index` is forced to `0`. It is built from
  `array_index_mask_nospec()`, which computes an all-ones mask when
  `index < size` and an all-zeros mask otherwise, *without a branch* the CPU can
  mispredict:

  ```c
  /* conceptual usage at a vulnerable site */
  if (x < array1_size) {
      x = array_index_nospec(x, array1_size);  /* speculation-safe clamp */
      y = array2[array1[x] * 4096];
  }
  ```

- `barrier_nospec()` emits an `LFENCE` (a speculation barrier; `csdb` on Arm) to
  stop speculation from running ahead of a check — used, for example, around the
  `access_ok()` test in the user-copy path so a mispredicted `access_ok()` can't
  speculatively read kernel memory.

- For the swapgs subvariant, the entry paths gain `LFENCE` via
  `FENCE_SWAPGS_KERNEL_ENTRY` / `FENCE_SWAPGS_USER_ENTRY`.

Expected: on a patched kernel the `spectre_v1` file reports the sanitization +
barrier mitigation as above; on an unmitigated system it reads `Vulnerable`.

!!! warning
    Blanket `LFENCE` on every branch is prohibitively slow, so Spectre v1
    defense is *site-by-site*. Coverage is therefore only as good as the audit —
    any unannotated attacker-reachable gadget remains exploitable, and research
    has shown index-masking mitigations can be incomplete against
    speculative-store and type-confusion variants.

## Detection

- Read `/sys/devices/system/cpu/vulnerabilities/spectre_v1` to see status.
- The leak relies on a cache covert channel; high-resolution timer abuse and
  repeated FLUSH+RELOAD / eviction loops over a probe array are behavioral
  signals, though noisy in practice.

## Mitigation

- Keep the kernel patched so vulnerable sites use `array_index_nospec()` /
  `barrier_nospec()`; audit new attacker-reachable bounds checks.
- Reduce side-channel resolution (coarsen or restrict high-precision timers in
  sandboxes such as browser JS engines).
- Layer with KASLR-strengthening features; note that a successful v1 leak can
  feed [info-leak-pointer-leak-aslr-bypass](info-leak-pointer-leak-aslr-bypass.md)
  workflows.

## References

- [Spectre Side Channels — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
- [CVE-2018-3693: Spectre v1 sub-variant (Bounds Check Bypass Store) — Red Hat](https://access.redhat.com/solutions/3523601)
- [Speculative Buffer Overflows: Attacks and Defenses (Kiriansky & Waldspurger)](https://people.csail.mit.edu/vlk/spectre11.pdf)
