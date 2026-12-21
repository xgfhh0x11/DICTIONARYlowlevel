# Spectre v1 bounds-check bypass kernel gadget

> Speculatively execute past a syscall-reachable bounds check (Spectre-PHT / CVE-2017-5753) so the kernel transiently reads out-of-bounds memory and leaks it through a cache side channel.

## Mechanism

Conditional branches are predicted by the pattern-history table (PHT). When the CPU mispredicts a bounds-check branch, it speculatively executes the in-bounds path with an *out-of-bounds* index before the misprediction is detected and the results are squashed.

!!! note
    A "Spectre v1 gadget" is kernel code of the shape `if (i < limit) y = arr2[arr1[i] * stride];`. By first training the branch predictor to take the in-bounds path, then calling with an out-of-bounds `i`, the kernel **speculatively** dereferences `arr1[i]` (out-of-bounds kernel memory) and uses the value to index `arr2`, leaving a footprint in the cache. Although the architectural state is rolled back, the cache state is not: the attacker recovers the secret byte by timing which line of `arr2` was pulled in (a Flush+Reload / Prime+Probe covert channel). This leaks kernel memory across the syscall boundary without any architectural OOB access.

## Walkthrough

Conceptual leak loop against a kernel gadget reachable from a syscall:

1. **Train:** invoke the syscall many times with in-bounds indices so the PHT predicts "taken".
2. **Flush:** evict the `arr2` probe array from cache (`clflush`).
3. **Trigger:** invoke once with a malicious out-of-bounds `i` pointing at the target kernel address; the branch mispredicts and the gadget speculatively loads `arr2[secret*stride]`.
4. **Recover:** time each line of `arr2`; the fastest (cached) line reveals `secret`.

```c
// userspace side-channel probe (transient window happens kernel-side):
for (k = 0; k < 256; k++){
    t = rdtscp(); volatile char v = probe[k*4096]; dt = rdtscp()-t;   // Flush+Reload
    if (dt < THRESHOLD) leaked = k;     // cached line == speculatively accessed byte
}
```

Expected result: one secret byte per round recovered via timing; repeat to dump kernel memory.

## Mitigation

The kernel inserts the `array_index_nospec()` macro (and `barrier_nospec()` / LFENCE) to clamp the index in the speculative path so the OOB load cannot proceed; `swapgs` variants use `FENCE_SWAPGS_*` barriers. These are applied at audited gadget sites rather than globally.

## References

- [Spectre Side Channels — Linux kernel documentation](https://www.kernel.org/doc/html/latest/admin-guide/hw-vuln/spectre.html)
