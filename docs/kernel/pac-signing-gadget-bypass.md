# PAC signing-gadget bypass (data PAC bypass)

> An attacker with kernel read/write reuses in-kernel code that signs pointers — a "signing gadget" — to forge valid PAC-signed pointers without ever recovering the PAC keys.

## Mechanism

!!! note "The invariant abused"
    ARMv8.3 Pointer Authentication (../mitigation/arm-pointer-authentication.md)
    stores a keyed cryptographic MAC (the **PAC**) in the unused high bits of a
    pointer. `PAC*` instructions sign, `AUT*` instructions verify; the keys
    live only in hardware registers an attacker cannot read. The design
    *assumes* that an attacker who can write a pointer into memory cannot
    produce a value that passes `AUT*`.

    That assumption fails once the attacker already has **kernel memory
    read/write**. PAC protects integrity, not confidentiality of *which code
    runs the signing*: the kernel itself contains code sequences that sign
    pointers. A **signing gadget** is any in-kernel sequence that takes a
    pointer the attacker influences, applies `PAC*` with a kernel key, and
    leaves the result somewhere the attacker can read. By driving such a
    gadget (via a kernel-call primitive) the attacker obtains a correctly
    signed pointer for free. Project Zero further showed an `AUTIA`+`PACIZA`
    pair acts as a **signing oracle**: a failed `AUT*` only flips one PAC bit
    rather than zeroing the pointer, so the attacker recovers the true
    signature by flipping that one bit back. Because the keys differ only by
    register, a gadget for one key can be repurposed for another. This is the
    **data PAC bypass**: PAC cannot defend control flow against an adversary
    who already controls kernel memory.

## Walkthrough

!!! warning "Conceptual — based on patched public research"
    From Brandon Azad's Project Zero analysis and Black Hat USA 2020 talk.
    Specific gadget addresses, registers, and bit positions are omitted.

**1. Start from kernel R/W.** Assume an existing
../primitive/arbitrary-read-primitive.md and
../primitive/arbitrary-write-primitive.md (e.g. from
mach-port-oriented-programming.md), plus a way to call a kernel function with
controlled arguments.

**2. Locate a signing gadget.** Find in-kernel code that signs a pointer you
control and stores it readably — the public example is the `AUTIA` then
`PACIZA` sequence inside `sysctl_unregister_oid()`.

??? example "Signing-oracle shape (conceptual)"
    ```text
    supply unsigned pointer P  (no valid PAC)
    AUTIA fails  -> P' = P with ONE pac bit flipped (not zeroed)
    PACIZA signs -> read out signed(P')
    flip the known bit back -> a pointer that passes AUT*  (no key needed)
    ```

**3. Forge the pointer you need.** Use the gadget/oracle to sign an arbitrary
target (e.g. a function pointer or a virtual-method pointer) so it
authenticates cleanly.

**4. Hijack a protected indirect branch.** Write the forged pointer into a
PAC-checked slot and let the kernel branch through it, achieving control flow
to attacker-chosen code despite PAC.

## Detection

- Repeated invocation of an unusual kernel routine (e.g. an sctl/sysctl
  unregister path) used purely as a signing primitive, often in tight loops.
- Kernel-call telemetry showing the same gadget executed many times with
  varying pointer arguments and results read back — the oracle pattern.
- This stage presupposes kernel R/W; the *earlier* memory-corruption signals
  (zone grooming, fake ports) are the more actionable detections.

## Mitigation

!!! warning "PAC alone is not a containment boundary"
    Once an attacker has kernel memory R/W, signing-gadget reuse means PAC
    cannot reliably stop them. Defenses must prevent that R/W in the first
    place and remove/diversify gadgets.

- **Eliminate the upstream memory-corruption bug** that grants R/W.
- **Harden the AUT* failure mode** so a failed authentication produces an
  unusable (canonically-invalid) pointer, closing the one-bit oracle.
- **Reduce signing gadgets:** avoid `PAC*`-then-store sequences over
  attacker-reachable pointers; diversify keys per context.
- **Hardware/architectural follow-ons** such as
  ../mitigation/arm-pacbti.md (PAC + Branch Target Identification) and
  enhanced PAC raise the bar but do not negate the data PAC limitation.

## References

- *iOS Kernel PAC, One Year Later* (Black Hat USA 2020) — Brandon Azad — <https://bazad.github.io/presentations/BlackHat-USA-2020-iOS_Kernel_PAC_One_Year_Later.pdf>
- *Examining Pointer Authentication on the iPhone XS* — Project Zero — <https://projectzero.google/2019/02/examining-pointer-authentication-on.html>
- *A survey of recent iOS kernel exploits* — Project Zero — <https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html>
