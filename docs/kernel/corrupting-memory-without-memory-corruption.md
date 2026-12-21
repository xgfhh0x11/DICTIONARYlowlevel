# Corrupting memory without memory corruption (CVE-2022-20186)

> An integer-overflow logic bug in the Arm Mali GPU kernel driver's alias-memory handling that yields a doubly-mapped physical page reachable through the GPU MMU — a page use-after-free with no classic CPU-side memory corruption.

## Mechanism

!!! note "The invariant that is broken"
    `kbase_mem_alias()` in the Arm Mali GPU kernel driver computes the number of
    pages backing an alias region as `nents * stride`, both user-supplied. A size
    limit is checked but **there is no overflow check**, so a large `stride`
    wraps the product to a tiny page count while the backing regions are still
    mapped. The result is a doubly-mapped page that stays GPU-accessible *after*
    the underlying regions are freed — a [use-after-free](../primitive/use-after-free.md) on a
    physical page reached entirely through the GPU's own MMU. No invalid CPU
    pointer is dereferenced and no type confusion occurs, so control-flow
    defenses such as kernel CFI are irrelevant; the boundary is crossed by GPU
    memory-management logic itself.

## Walkthrough

Conceptual reproduction drawn from the GitHub Security Lab advisory and writeup.

1. Allocate small GPU regions and create an alias whose `stride` overflows
   `nents * stride`, producing overlapping / doubly-mapped backing pages.
2. Free the underlying regions so the doubly-mapped physical page becomes free
   while still mapped to the GPU (UAF on a physical page).
3. Manipulate the device's shared memory pool so this freed page is the next
   page handed out.
4. Force allocation of new GPU page tables (map many pages) so the freed page is
   reused as a page-table directory (PGD).
5. Write through the still-valid GPU mapping to forge page-table entries, giving
   arbitrary physical read/write.
6. Use that physical R/W to patch kernel data / disable SELinux and escalate to
   root — no control-flow hijack required.

## Detection

- Untrusted / third-party apps opening the Mali device node (e.g. `/dev/mali0`)
  and issuing alias/import ioctls.
- Anomalous `kbase_mem_alias` parameters: very large `stride`, or `nents`/`stride`
  combinations near integer-overflow boundaries.
- GPU MMU faults or page-table inconsistencies logged by the kbase driver.
- Unexpected SELinux transition to permissive correlated with GPU workload from
  a sandboxed app.
- Privilege-escalation indicators (root shell, SELinux disabled) originating
  from an app-sandbox UID.

## Mitigation

- Apply the June 2022 Android security patch / Arm fix (reported Jan 15 2022,
  Arm fix Apr 2 2022) that adds the missing overflow check.
- Keep the Mali kbase driver on a fixed Bifrost / Valhall release.
- Restrict / seccomp-filter GPU device access from untrusted app domains where
  feasible.
- Note that control-flow-only defenses (kernel CFI) do **not** help here;
  prioritize patching plus page-table-integrity protections.
- Apply compiler-level integer-overflow sanitization on size computations in
  driver code.

## References

- [Corrupting memory without memory corruption — GitHub Security Lab](https://github.blog/security/vulnerability-research/corrupting-memory-without-memory-corruption/)
- [GHSL-2022-053: Use-after-free in alias memory of the Arm Mali GPU kernel driver (CVE-2022-20186)](https://securitylab.github.com/advisories/GHSL-2022-053_Arm_Mali/)
