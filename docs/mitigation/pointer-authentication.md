# Pointer Authentication (PAC)

> ARMv8.3-A Pointer Authentication signs pointers with a keyed cryptographic MAC stored in their unused high bits, so tampered code or data pointers fail authentication before use — raising the bar for ROP/JOP and pointer-corruption attacks.

## Mechanism

!!! note "Why the boundary holds"
    A 64-bit virtual address only uses a subset of its bits, leaving a free field in
    the top of every pointer. **PAC** fills that field with a **Pointer Authentication
    Code**: a truncated MAC computed over `(pointer value, 64-bit context/modifier)`
    keyed by a secret 128-bit key, using a lightweight tweakable cipher (**QARMA**).

    The architecture provides five keys — two for instruction/code pointers
    (`APIAKey`, `APIBKey`), two for data pointers (`APDAKey`, `APDBKey`), and a general
    key (`APGAKey`). A **sign** instruction (`PACIA`, `PACIB`, `PACDA`, …) inserts the
    PAC; an **authenticate** instruction (`AUTIA`, `AUTIB`, …) recomputes and checks it,
    restoring a usable pointer on success or **poisoning** it (so a later dereference
    faults) on failure. `XPAC*` strips a PAC without checking.

    The boundary holds because an attacker who corrupts a protected pointer cannot
    produce a valid PAC for the new value without the secret key. The **context/modifier**
    binds each PAC to a usage site (e.g. the stack-pointer value for a return address),
    preventing a validly-signed pointer from being **replayed** into a different slot.
    This gives forward-edge (indirect call/branch) and backward-edge (return address)
    integrity cheaply, in hardware. See
    [ARM Pointer Authentication](arm-pointer-authentication.md) for the base entry and
    examining PAC on the iPhone XS
    for Apple's hardened deployment.

## Walkthrough

High-level, conceptual (from ARM/Qualcomm docs and public research):

1. **Sign on production.** On function entry the compiler emits `PACIASP` (sign the
   return address in LR with the SP as context); for a signed code pointer it emits a
   `PAC*` with an appropriate modifier.
2. **Store/transit.** The signed pointer lives in memory with its PAC in the high bits.
3. **Authenticate on use.** Before a return (`RETAA`/`RETAB`) or indirect branch
   (`BRAA`/`BLRAA`) the CPU authenticates; a mismatch poisons the pointer and the
   subsequent fetch faults.
4. **Apple hardening (A12+).** Different keys per exception level (EL0 vs EL1), so
   userspace cannot forge kernel-signed pointers; keys are diversified and held in
   hardware-managed registers; per-key enable bits in `SCTLR_EL1`.

??? example "Sign / authenticate sketch"
    ```
    PACIASP            ; sign LR using SP as context (function prologue)
    ; ... function body ...
    RETAB              ; authenticate-and-return; poisons LR if tampered
    ```
    Conceptual only — no key material, gadget chains, or offsets are given.

!!! warning "Known bypass classes"
    PAC is not a complete CFI. Public research shows:
    **signing gadgets/oracles** (coercing the victim to sign an attacker-chosen pointer,
    e.g. the historic `AUTIA`→`PACIZA` sequence) — see
    PAC signing-oracle reuse;
    **PACMAN** speculative side channel that leaks PAC-verification outcomes — see
    PACMAN;
    **brute force** of the small PAC field where re-tries are cheap; and
    **cross-key / cross-context reuse** when contexts are not unique. Hardened schemes
    (PACStack, PARTS, PACtight) tighten context selection to close replay gaps.

## Detection

- Repeated **PAC-failure faults** (poisoned-pointer dereference aborts, `FPAC` traps on
  ARMv8.6 fault-on-fail) are a strong tamper / exploitation signal — surface them in
  crash telemetry rather than silently recovering.
- Bursts of process crashes with poisoned-pointer signatures can indicate PAC
  brute-forcing.
- On Apple platforms, kernel panics referencing authentication failures.

## Mitigation

- **Deploy PAC** with a toolchain that signs return addresses and code pointers
  (`-mbranch-protection=pac-ret`/`standard`; combine with BTI for full PACBTI). Keep
  contexts unique per pointer class/site to prevent replay.
- Adopt **fault-on-authentication** (ARMv8.6 FPAC) so a forged pointer faults at the
  AUT* instruction instead of at a later, attacker-influenced dereference.
- Per-EL / per-process key diversification (as Apple does) to contain key exposure.
- **Caveats:** PAC cannot stop an attacker who has both arbitrary memory access *and* a
  usable signing gadget or speculation oracle; treat it as one layer alongside
  [MTE](arm-memory-tagging-extension.md), CFI, and shadow stacks.

## References

- [Qualcomm — Pointer Authentication on ARMv8.3 (PDF)](https://www.qualcomm.com/content/dam/qcomm-martech/dm-assets/documents/pointer-auth-v7.pdf)
- [Project Zero — Examining Pointer Authentication on the iPhone XS](https://projectzero.google/2019/02/examining-pointer-authentication-on.html)
- [PAC it up: Towards Pointer Integrity using ARM Pointer Authentication (USENIX Security '19)](https://www.usenix.org/system/files/sec19fall_liljestrand_prepub.pdf)
