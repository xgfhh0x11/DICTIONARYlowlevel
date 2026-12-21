# Cache Speculation Side-channels (Arm whitepaper)

> Arm's foundational whitepaper describing how speculative execution leaks data through cache state on Arm cores, and the CSDB/SB barrier sequences that mitigate it.

## Mechanism

!!! note "Why speculation leaks through the cache"
    Modern Arm cores execute instructions *speculatively* past unresolved
    branches and permission checks. Speculative work is rolled back
    architecturally if mis-speculated, but its **microarchitectural side
    effects on the cache persist**. The core pattern Arm describes: a value
    is loaded speculatively, and "the speculatively loaded value could then
    be used to form an address for a second load or indirect branch that can
    also be performed speculatively." That second access **allocates a cache
    line whose index depends on the secret**. An attacker who can measure
    cache hit/miss latency afterwards recovers the secret — fast = the line
    was cached (hit), slow = it was not (miss). The architectural rollback
    never undoes the cache footprint, so the leak survives mis-speculation.

The whitepaper enumerates the speculation-based cache timing channels:

- **Variant 1 — bounds-check bypass (CVE-2017-5753):** untrusted out-of-range
  indices are passed to privileged code, which speculatively reads beyond the
  bounds check and then leaks that data into the cache.
- **Variant 2 — branch target injection (CVE-2017-5715):** lower-privilege code
  trains the branch predictor so higher-privilege code speculatively executes
  an attacker-chosen gadget that leaks a secret via cache timing.
- **Variant 3 — rogue data cache load (CVE-2017-5754):** on some implementations,
  speculative loads from permission-faulted locations still return data usable
  for further speculation, allowing lower-EL code to read inaccessible memory.

## Walkthrough

The variant-1 mitigation pairs a **conditional select** (which zeroes the
untrusted offset on the out-of-range path) with **CSDB**, the *Consumption of
Speculative Data Barrier*. CSDB guarantees that "no instruction, other than a
branch instruction, appearing in program order after the CSDB can be
speculatively executed using the results of any data value predictions."

```asm
; AArch64 — bounds-check bypass mitigation
    CMP   X0, X1            ; X0 = untrusted offset, X1 = limit
    BGE   out_of_range
    CSEL  X0, XZR, X0, GE   ; force X0 = 0 on the out-of-range path
    CSDB                    ; bar speculation that consumes the predicted X0
    LDRB  W4, [X5, X0]      ; now safe to dereference with X0
```

```asm
; AArch32 equivalent
    CMP    R0, R1
    BGE    out_of_range
    MOVGE  R0, #0           ; conditional move zeroes the offset
    CSDB
    LDRB   R4, [R5, R0]
```

Arm states this CSEL/MOV + CSDB combination is sufficient to address the
problem on all current and future Arm implementations. In the Linux kernel the
equivalent appears through architecture-neutral `nospec`/`array_index_nospec`
accessors that emit the CSDB sequence.

!!! warning "DSB+ISB is the heavy-handed fallback"
    Where the conditional-select + CSDB sequence cannot be inserted, an
    alternative is a full **`DSB SYS`** followed by **`ISB`**, which forcibly
    serializes and drains speculation. Arm notes this "is likely to have a much
    greater performance effect" than CSDB and should only be used when the
    lighter sequence is impractical.

??? example "The SB instruction (ARMv8.0-SB)"
    Newer cores implement the **`SB`** (Speculation Barrier) instruction, which
    prevents instructions after it from being speculatively executed using
    state computed from speculative execution before it. `SB` is only available
    on processors implementing the ARMv8.0-SB extension; cores without it fall
    back to the `DSB`+`ISB` sequence. `SB` is intended for guarding
    unconditional changes of control flow (e.g. the start of a routine reached
    after an indirect branch) where a value-dependent barrier like CSDB does
    not apply.

## Mitigation

- Insert CSEL/MOV + **CSDB** after bounds checks on untrusted indices
  (variant 1); use kernel `array_index_nospec`-style accessors.
- Use branch-predictor hardening / invalidation and indirect-branch
  restrictions for variant 2.
- Variant 3 is addressed by KPTI-style kernel/user separation on affected
  implementations.
- Use `SB` where available, else `DSB SYS` + `ISB`, to bar speculation across
  unconditional control-flow changes.

## References

- [Arm Whitepaper: Cache Speculation Side-channels (v2.4, Sept 2018)](https://www.readkong.com/page/whitepaper-cache-speculation-side-channels-date-september-3097626)
- [Arm Whitepaper: Cache Speculation Side-channels (v2.5, June 2020, PDF)](https://documentation-service.arm.com/static/61f904cafa8173727a1b7286)
- [Arm: Cache Speculation Side-channels — Linux kernel mitigations (PDF)](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Kernel_Mitigations_Detail_v1.5.pdf)
- [Arm CPU Security Bulletin: Spectre/Meltdown](https://developer.arm.com/documentation/110280/3-0/)
