# Examining Pointer Authentication on the iPhone XS (kernel PAC bypasses / brute-force)

> Brandon Azad's Project Zero analysis of Apple's A12 PAC implementation, showing how an arbitrary kernel R/W primitive can forge A-key PAC signatures (and why naive PAC is brute-forceable).

## Mechanism

!!! note "Bug class / invariant"
    ARM **Pointer Authentication (PAC)** signs pointers with a keyed MAC (the PAC) stored
    in unused high bits; the CPU verifies the PAC before using a pointer, so a corrupted
    pointer fails authentication. The invariant PAC is *supposed* to guarantee: **an
    attacker cannot produce a validly-signed pointer they didn't legitimately obtain.**
    Azad's research examined Apple's A12 hardening and showed the boundary can be crossed
    when an attacker already has a **kernel read/write primitive**: by reusing the CPU's own
    signing operations (signing gadgets) or by reading/replaying signed pointers, an
    attacker can effectively **forge A-key signatures** sufficient to execute kernel code
    via JOP. Separately, where the PAC field is small, naive PAC can be **brute-forced**
    because a failed authentication is observable. The takeaway: PAC raises the bar but is
    not a complete defense once kernel R/W exists.

## Walkthrough

High-level, conceptual (from the public Project Zero writeup):

1. Start from an existing kernel read/write primitive (from a separate memory-corruption bug).
2. Observe that certain kernel code paths sign pointers with the A keys (signing gadgets).
3. Coerce or reuse those operations to obtain a validly-signed pointer for an
   attacker-chosen value (forging the PAC without knowing the key).
4. Use the forged, signed pointers to build a JOP chain that passes PAC checks.
5. Execute arbitrary code in the kernel. (Azad reported these techniques were mostly fixed
   in iOS 12.1.3.) The complementary brute-force angle exploits observable
   auth-failure behavior when the PAC is short.

!!! warning
    This is research demonstrating **PAC bypass classes**, not a turnkey exploit. It
    presupposes a pre-existing kernel R/W primitive and targets specific A12-era behavior
    that Apple subsequently hardened.

## Detection

- On Apple platforms, defense is primarily preventive (hardware + signed boot); host-level
  detection is limited. Unexpected kernel panics referencing PAC/auth failures may indicate
  brute-force or forgery attempts.
- Keep devices reporting/attesting current OS versions; out-of-date devices are the exposure.

## Mitigation

- Patch: the specific signing-gadget/forgery techniques were addressed in iOS updates
  (12.1.3 onward); keep devices current.
- Architectural hardening: larger PAC fields, diversified keys/contexts, and gadget
  reduction; pair with [CTRR](ctrr.md) and PPL so kernel R/W is harder to weaponize.
- Treat PAC as one layer of [ARM Pointer Authentication](arm-pointer-authentication.md)-based
  defense-in-depth, not a sole barrier.

## References

- [Examining Pointer Authentication on the iPhone XS (Project Zero)](https://googleprojectzero.blogspot.com/2019/02/examining-pointer-authentication-on.html)
- [iOS Kernel PAC, One Year Later (Brandon Azad, Black Hat USA 2020)](https://bazad.github.io/presentations/BlackHat-USA-2020-iOS_Kernel_PAC_One_Year_Later.pdf)
