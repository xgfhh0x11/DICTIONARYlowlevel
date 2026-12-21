# Out of Control (CET) call-site reuse "Out of Control" kernel writeup

> Applying the classic Out-of-Control call-site idea to the Intel CET era: because IBT is coarse-grained (any `ENDBR`-marked entry is a legal forward target) and the shadow stack only constrains returns, call-preceded / entry-point gadget reuse remains a residual attack surface against CET-protected code.

## Mechanism

!!! note
    Intel **CET** has two halves: a **shadow stack** (backward edge) that copies
    each return address and faults (`#CP`) if the on-stack copy is tampered, and
    **Indirect Branch Tracking / IBT** (forward edge) that requires every
    indirect `call`/`jmp` to land on an `ENDBR64`/`ENDBR32` instruction.
    Crucially, IBT is the **weakest form of CFI**: *any* indirect branch may
    target *any* `ENDBR`-marked location — there is a single equivalence class,
    not a per-call-site target set. This is structurally the same coarse policy
    that the 2014 [Out of Control](out-of-control.md) paper broke with
    Entry-Point (EP) gadgets, now re-expressed against hardware: every `ENDBR`
    is an EP gadget candidate.

The shadow stack does close the classic Call-Site (CS) / ROP gadget avenue —
returns must match the real caller — so CET is stronger than coarse CFI alone.
The residual surface is on the **forward edge**: COP/JOP-style chaining between
`ENDBR`-marked entries, and exploitation of compatibility features.

## Walkthrough

!!! warning
    This note is **conceptual**. It captures the publicly argued weaknesses of
    coarse IBT (notably the grsecurity analysis below); it does not reproduce a
    specific public kernel CET exploit. Treat the gadget-chaining steps as the
    general shape of the attack, not a verified PoC.

```text
Residual forward-edge surface under CET/IBT
-------------------------------------------
1. IBT marks every indirect-call target with ENDBR64 (single class).
2. Any indirect call can reach any ENDBR -> EP-gadget-style dispatch survives.
3. Legacy Code Bitmap allows non-IBT (legacy) code regions -> mixed paths
   reintroduce un-tracked indirect branches.
4. Shadow stack blocks ret-based (CS) chaining, pushing attackers toward
   call/jmp-oriented (COP/JOP) reuse within the ENDBR target set.
```

The grsecurity analysis contrasts this single-class IBT with fine-grained RAP,
which derives tens of thousands of distinct pointer/function classes
(reportedly over 30,000 function-pointer classes and 47,000 function classes for
Chromium) — orders of magnitude tighter than "any ENDBR".

## Detection

- ELF CET markings are visible via `readelf -n` (CET property notes); absence of
  IBT or presence of legacy-bitmap regions widens the surface.
- A `#CP` (control-protection) fault indicates a caught shadow-stack mismatch or
  a missing-`ENDBR` indirect branch.

## Mitigation

- Pair coarse IBT with **fine-grained** forward CFI such as
  [FineIBT](fineibt.md) or [RAP](pax-grsecurity-rap.md) to shrink the `ENDBR`
  target class.
- Keep the [shadow stack](intel-cet-shadow-stack.md) enabled for backward-edge
  integrity; see also
  [shadow-stack-aware ROP](shadow-stack-aware-rop.md) and
  [COOP for Intel CET bypass](coop-for-intel-cet-bypass.md) for forward-edge
  reuse techniques that survive the shadow stack.
- Minimise / eliminate Legacy Code Bitmap regions so no un-tracked code path
  remains.

## References

- [On the Effectiveness of Intel's CET Against Code Reuse Attacks (grsecurity)](https://grsecurity.net/effectiveness_of_intel_cet_against_code_reuse_attacks)
- [CET Shadow Stack — The Linux Kernel documentation](https://docs.kernel.org/arch/x86/shstk.html)
- [Out Of Control: Overcoming Control-Flow Integrity (Goktas et al., IEEE S&P 2014)](https://www.ieee-security.org/TC/SP2014/papers/OutOfControl_c_OvercomingControl-FlowIntegrity.pdf)
