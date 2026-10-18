# ARM PACBTI (combined PAC + BTI)

> Armv8.1-M extension for Cortex-M that combines Pointer Authentication (signs return addresses) with Branch Target Identification (landing pads), mitigating ROP and JOP together on microcontrollers.

## Mechanism

!!! note "Why it works"
    ROP corrupts return addresses; JOP corrupts indirect-branch targets. PACBTI
    addresses both on the Armv8.1-M (Cortex-M) profile by bringing the two
    AArch64-style defenses to the M-class architecture:

    - **PAC half** signs the return address. The `PAC` instruction computes a
      cryptographic signature over the value (LR) keyed by a secret and tweaked
      with the stack pointer; the 32-bit PAC is held in a **separate GPR (R12)**
      rather than spare pointer bits (M-profile pointers have no spare top bits).
      `AUT` re-verifies before the value is used.
    - **BTI half** requires indirect-branch destinations to be landing-pad
      instructions, exactly as on AArch64 — blocking gadget entry mid-function.

    Relevant instructions (per Arm): `PAC`/`AUT` (sign/authenticate LR with SP as
    modifier), `PACG`/`AUTG` (general GPR signing), `BXAUT` (indirect branch with
    authentication), `BTI`, and combined `PACBTI`. Encodings sit in **NOP space**,
    so older M-cores execute them as NOPs (binary compatibility). Keys are 128-bit
    (`PAC_KEY_P`/`PAC_KEY_U`, with secure/non-secure `_S`/`_NS` variants); enabled
    via `CONTROL.PAC_EN` and `CONTROL.BTI_EN`. First cores: **Cortex-M85** and
    **Cortex-M52**.

    Invariant: *a corrupted return address fails `AUT`, and a corrupted indirect
    target lands off a pad* — either path faults instead of redirecting control.

## Walkthrough

**1. Build with combined branch protection.**

```text
$ arm-none-eabi-gcc -mcpu=cortex-m85 -mbranch-protection=standard -c f.c
# GCC: 'standard' "turns on all types of branch protection features"
#      (equivalent to pac-ret + bti for the profile)
```

**2. A protected function signs LR on entry, authenticates on exit.**

```text
foo:
    pac   r12, lr, sp        ; sign LR (PAC -> R12)
    push  {r4, lr}
    ...
    pop   {r4, lr}
    aut   r12, lr, sp        ; verify; corrupted LR -> fault
    bx    lr
```

**3. Observe the fault on a ROP attempt.** Overwriting the saved return address
on the stack and letting the epilogue run `AUT` produces a failed
authentication: "an INVSTATE UsageFault exception is generated," instead of
returning to the attacker gadget.

!!! warning "Microcontroller-scoped"
    PACBTI is the M-profile (Armv8.1-M) counterpart of AArch64
    [PAC](arm-pointer-authentication.md) + [BTI](arm-branch-target-identification.md);
    it targets embedded/IoT firmware. PAC there is a 32-bit tag in a register, so
    the brute-force surface differs from the 64-bit-pointer AArch64 case.

## Mitigation

(*Residual risk.*) Like its AArch64 components: BTI is coarse (any valid pad is
reachable) and PAC can be attacked via signing oracles if attacker-controlled
data is ever signed and the result observed; PACBTI raises the bar rather than
guaranteeing CFI.

## References

- Arm Community. *Armv8.1-M Pointer Authentication and Branch Target
  Identification Extension.* —
  <https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/armv8-1-m-pointer-authentication-and-branch-target-identification-extension>
- Arm. *Introducing Cortex-M52.* —
  <https://developer.arm.com/community/arm-community-blogs/b/internet-of-things-blog/posts/introducing-cortex-m52>
