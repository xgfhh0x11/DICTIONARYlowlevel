# PACTight: Tightly Seal Your Sensitive Pointers with PAC

> A PAC-based scheme that binds each sensitive pointer to a unique, location-specific modifier so the pointer becomes unforgeable, non-copyable, and non-dangling — closing the PAC-reuse/replay gap left by type-only signing.

## Mechanism

!!! note "Why it works"
    Plain [PAC](pac.md) signing and type-based schemes
    ([PARTS](parts-pointer-integrity-using-arm-pointer-authentication.md)) reuse
    the same modifier for many pointers of the same type. That reuse lets an
    attacker **replay** a captured signed pointer or **copy** it into another
    slot of the same type. PACTight removes the reuse by giving every protected
    pointer a **strong, unique modifier**.

    The modifier ties the signature to two things the attacker cannot freely
    reproduce:

    - a **per-pointer random unique ID**, kept in a side **metadata table** keyed
      by the object, and
    - the **storage address** where the pointer lives.

    From these, PACTight enforces three properties on a sensitive pointer:

    1. **Unforgeable** — a valid PAC cannot be produced without the secret key
       and the correct modifier.
    2. **Non-copyable** — because the storage address is part of the modifier, a
       pointer signed at slot *A* fails authentication if moved to slot *B*; the
       attacker cannot transplant a signed pointer elsewhere.
    3. **Non-dangling** — the unique ID lives in metadata that is invalidated
       when the object is freed, so a stale pointer to reclaimed memory no longer
       authenticates — addressing
       use-after-free on the protected pointers.

    Together these make the modifier non-replayable: each `(location, identity)`
    pair is distinct, so PACs cannot be reused across slots or across object
    lifetimes.

## Walkthrough

High-level, from the paper's instrumentation. PACTight automates protection at
four levels and uses real ARM PA instructions.

**1. Sign on store.** When a sensitive pointer is written, look up/allocate its
unique ID, derive the modifier from `(unique_id, storage_address)`, and sign:

```text
; modifier = combine(unique_id_from_metadata, &slot)
PACIA  x_ptr, x_modifier      ; seal pointer to this identity + location
```

**2. Authenticate on use.** Before dereference or indirect branch, recompute the
modifier from the *current* slot and metadata and verify:

```text
AUTIA  x_ptr, x_modifier      ; fails if moved, replayed, or object freed
```

**3. Four protection levels.** The instrumentation covers (a) **forward-edge**
code pointers / function pointers, (b) **backward-edge** return addresses,
(c) **C++ VTable** pointers, and (d) general **sensitive data pointers**.

??? example "Why copy and dangling both fail"
    Copying changes `storage_address`, so the recomputed modifier no longer
    matches the sealed PAC. Freeing the object invalidates the metadata entry, so
    the unique-ID lookup at use-time yields a different (or absent) value — again
    a modifier mismatch. No new signing oracle is required for either check.

## Detection

- **PAC authentication faults** on forward edges, vtable dispatch, or pointer
  dereferences indicate copy/replay or stale-pointer use; surfaced as
  `SIGSEGV`/`SIGILL` from the poisoned pointer.
- **Crash clustering** on C++ virtual-call sites or freed-object accesses points
  to UAF/type-confusion exploitation attempts being caught by the seal.
- **Metadata-table anomalies** (lookups for freed IDs) can be instrumented as a
  host telemetry signal where the runtime exposes them.

## Mitigation

PACTight *is* the hardening — build sensitive code with the PACTight LLVM
instrumentation on ARMv8.3-A+ PA hardware.

- **Choose enforcement level by risk.** Enabling all four levels gives the
  strongest defense at modest cost (reported average overhead ~4.07% across 30
  applications including NGINX).
- **Combine with complementary defenses.** Pair with
  [BTI](arm-branch-target-identification.md) for indirect-branch landing pads and
  with [PACStack](pacstack-an-authenticated-call-stack.md) where a chained
  backward edge is preferred.

!!! warning "Known caveats"
    Security still rests on PA-key/secret confidentiality and on metadata
    integrity. Speculative PAC-forgery attacks such as PACMAN and
    leftover signing/verification gadgets
    (PAC signing-gadget bypass) are residual
    risks. Only pointers the compiler classifies as *sensitive* are sealed;
    unprotected data pointers remain corruptible.

## References

- Ismail, Quach, Jelesnianski, Jang, Min. *Tightly Seal Your Sensitive Pointers
  with PACTight.* USENIX Security 2022. —
  <https://www.usenix.org/conference/usenixsecurity22/presentation/ismail>
- PACTight paper (preprint, arXiv:2203.15121). —
  <https://arxiv.org/abs/2203.15121>
- PACTight source code. — <https://github.com/cosmoss-jigu/pactight>
