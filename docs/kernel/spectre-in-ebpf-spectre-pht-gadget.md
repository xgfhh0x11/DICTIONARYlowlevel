# Spectre-in-eBPF Spectre-PHT (v1) gadget

> Load an unprivileged eBPF program that, after a verifier-approved bounds check, speculatively performs an out-of-bounds load and leaks the secret through a cache-encoding second load — a Spectre v1 (PHT / bounds-check-bypass) gadget inside the kernel.

## Mechanism

!!! note
    Spectre v1 (Pattern History Table, a.k.a. bounds-check bypass) abuses the
    conditional-branch predictor. After a check like `if (index < bound)`, the CPU can
    **speculatively** take the in-bounds path even when `index` is actually out of bounds,
    transiently dereferencing attacker-chosen memory and leaving a measurable cache
    footprint. eBPF makes this dangerous because an *unprivileged* user can load a program
    the verifier proves **architecturally** safe, yet the same program can still leak along a
    **speculative** path the verifier must reason about separately. The verifier's invariant
    is: *no load or pointer-ALU may reach an out-of-bounds address even under
    misspeculation.* Historically (commit `9183671af6db`) the verifier simply **rejected**
    programs whose speculative paths it could not prove safe — which, per LWN, "affects 31% to
    54% of programs." The newer approach keeps verifying speculative paths but inserts a
    **speculation barrier** (`BPF_NOSPEC`) when it cannot prove safety.

## Walkthrough

The canonical gadget is two dependent array accesses, where the first load is speculatively
out-of-bounds and the second encodes the leaked byte into cache state:

```c
/* pseudo-BPF: arr1_base, arr2_base are map pointers; index is attacker-controlled */
if (index < arr1_size) {          /* mispredicted as taken */
    v   = arr1[index];            /* speculative OOB read of secret byte */
    tmp = arr2[v * 64];           /* secret -> cache line -> Flush+Reload */
}
```

The verifier defends this in two layers:

- **ALU sanitization / index masking** — "ALU sanitization was introduced to ensure that a
  subsequent ptr access can never go OOB, even under speculation," historically implemented as
  a branchless `AND` of the pointer/index with a derived mask rather than relying on the
  branch.
- **`BPF_NOSPEC` barrier** — emitted on speculative paths the verifier cannot prove safe. The
  JIT lowers it to an architecture fence: on x86_64 an **`LFENCE`** (ensures no later
  instruction executes, even speculatively, until prior instructions retire), on arm64 the
  **`SB`** speculation-barrier instruction.

Relevant verifier plumbing from the patch series includes renaming `sanitize_stack_spill` to
`nospec_result`, inserting `BPF_NOSPEC`, allowing nospec-protected variable-offset stack
access, and per-arch opt-outs `bpf_jit_bypass_spec_v1()` / `bpf_jit_bypass_spec_v4()`. Tests
assert barrier placement via the `__xlated_unpriv` annotation (the nospec appears in the
translated unprivileged program).

## Detection

These are side-channel info leaks, not memory corruption, so there is no crash to catch. The
practical risk signal is **the ability to load unprivileged eBPF programs** on an affected
kernel; the kernel Spectre documentation notes that "the only known real-world BHB attack
vector was via unprivileged eBPF."

## Mitigation

- `kernel.unprivileged_bpf_disabled = 1` (or `2`) forbids unprivileged BPF program loads,
  removing the attack surface entirely.
- Mainline mitigation is the verifier's index masking plus automatic `BPF_NOSPEC`/`LFENCE`
  insertion on speculative paths it cannot prove safe.

## References

- [bpf: Mitigate Spectre v1 using barriers (LWN)](https://lwn.net/Articles/1018306/)
- [Spectre Side Channels — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/hw-vuln/spectre.html)
