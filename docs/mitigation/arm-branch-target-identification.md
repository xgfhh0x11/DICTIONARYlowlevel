# ARM Branch Target Identification

> Armv8.5 coarse-grained CFI: inside guarded pages, every indirect branch must land on a `BTI` instruction or it raises a Branch Target Exception — killing JOP/ROP gadgets that start mid-function.

## Mechanism

!!! note "Why it works"
    JOP/ROP chains jump to arbitrary addresses — the middle of a function, a
    `pop`/`ret` sequence, a register-call gadget. BTI removes most of those
    targets by demanding that the destination of an *indirect* branch be a
    declared **landing pad**.

    Enforcement applies only inside **guarded pages**, marked by the **GP bit** in
    the stage-1 translation descriptor (Linux `PTE_GP = 1 << 50`). When an
    indirect branch (`BR`, `BLR`) executes, the CPU records its type in
    **PSTATE.BTYPE**; while `BTYPE != 0b00` inside a guarded page, the *next*
    instruction must be a compatible landing pad:

    - `BTI c` — valid target of an indirect **call** (`BLR`).
    - `BTI j` — valid target of an indirect **jump** (`BR`).
    - `BTI jc` — valid for both. (A function-entry PAC sign instruction also
      counts as a landing pad.)

    If the landed-on instruction is not a compatible `BTI`, the CPU raises a
    **Branch Target Exception** (Linux EC `ESR_ELx_EC_BTI = 0x0D`, delivered as
    `SIGILL`). The invariant: *an indirect branch may only enter code the compiler
    explicitly marked as an entry point*, so gadgets starting at non-pad bytes
    are unreachable indirectly.

## Walkthrough

**1. Build with BTI and verify the ELF marking.** Enforcement requires the
GNU-property note, not just the instructions:

```text
$ clang --target=aarch64-linux-gnu -mbranch-protection=bti -c f.c -o f.o
# or: gcc -mbranch-protection=bti

$ readelf -n a.out | grep -A1 'AArch64 feature'
  Properties: AArch64 feature: BTI
# note type GNU_PROPERTY_AARCH64_FEATURE_1_AND (0xc0000000), bit 0 = BTI
```

The loader applies `PROT_BTI` (the guarded-page GP bit) only when this note is
present.

**2. Inspect a protected function — it starts with a landing pad.**

```text
0000000000000730 <main>:
 730:  d503245f   bti  c            # call landing pad
 734:  a9bf7bfd   stp  x29, x30, [sp, #-16]!
 ...
```

**3. Observe a bypass attempt fault.** Computing an indirect call into the
middle of a function (e.g. `734`, past the `bti c`) on a BTI-enforcing kernel
raises a Branch Target Exception → `SIGILL`, instead of executing the gadget.

```text
$ cat /proc/cpuinfo | grep -o bti      # HWCAP2_BTI advertised
bti
```

!!! warning "Coarse, not fine-grained"
    BTI only checks that the target is *some* landing pad of the right kind, not
    that it is the *correct* one. Whole valid function entries remain reachable, so
    call-oriented attacks that chain legitimate entry points still work; BTI is
    meant to be combined with [PAC](arm-pointer-authentication.md) (see
    [PACBTI](arm-pacbti.md)).

## Mitigation

(*Residual risk.*) Gadgets that begin exactly at a `BTI c`/`BTI j` are still
usable; large binaries have many landing pads. Pairing BTI with PAC-protected
return addresses (`pac-ret+bti`) closes the return side that BTI does not cover.

## References

- Arm Community. *Enabling PAC and BTI on AArch64 for Linux.* —
  <https://developer.arm.com/community/arm-community-blogs/b/architectures-and-processors-blog/posts/enabling-pac-and-bti-on-aarch64>
- GCC. *AArch64 Options (-mbranch-protection).* —
  <https://gcc.gnu.org/onlinedocs/gcc/AArch64-Options.html>
