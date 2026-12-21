# RSB stuffing / RSB filling

> Overwriting every entry of the Return Stack Buffer with controlled benign entries on context switch and VM-exit, so no attacker- or guest-controlled return prediction survives and the RSB never underflows into the BTB.

## Mechanism

!!! note
    The **Return Stack Buffer** (RSB, a.k.a. Return Address Stack) is a small
    hardware stack predicting return targets: a `call` pushes the return address,
    a `ret` pops it as the predicted target. When more `ret`s execute than
    preceding `call`s, the RSB **underflows**; on Skylake and some later cores the
    predictor then **falls back to the BTB** (the indirect predictor), which an
    attacker may have poisoned — the ret2spec / SpectreRSB primitive. The kernel
    defends by **stuffing** the RSB with controlled benign entries on context
    switch and VM-exit, so (a) every entry is a known speculation trap rather than
    attacker/guest-controlled, and (b) the RSB never underflows into the BTB. The
    RSB is ~16 entries deep on the Intel cores measured by ret2spec.

## Walkthrough

In Linux the fill is `FILL_RETURN_BUFFER` in
`arch/x86/include/asm/nospec-branch.h`. It pushes `RSB_CLEAR_LOOPS = 32` benign
entries; each stuffed slot does a real `call` (to push an RSB entry) followed by
a speculation trap at the return site:

```c
#define RSB_CLEAR_LOOPS  32   /* To forcibly overwrite all entries */

/* __FILL_RETURN_SLOT, conceptually: */
//   ANNOTATE_INTRA_FUNCTION_CALL
//   call  772f          ; push a benign RSB entry
//   int3                ; speculation trap if speculatively "returned" to
//   772:
```

The loop runs `nr/2` iterations doing two slots each, then cleans the pushed
return addresses off the real stack with
`add $(BITS_PER_LONG/8)*2, %_ASM_SP` and adds an `lfence` as a barrier against
`jnz` misprediction. The header comment notes each RSB entry, if used for a
speculative `ret`, lands in an infinite `pause; lfence; jmp` capture loop.

The macro is patched in via `ALTERNATIVE_2` on the relevant CPU feature, so the
cost is paid only where the mitigation is needed.

## Mitigation

This *is* a mitigation — for ret2spec / SpectreRSB and for cross-privilege RSB
poisoning. Note the limitation: the authors of SpectreRSB report that no single
known defense (Retpoline included) stops every RSB variant, and RSB refilling was
shipped on Skylake-and-newer client parts but not universally, so deployment gaps
existed.

## References

- [linux/arch/x86/include/asm/nospec-branch.h (torvalds/linux)](https://github.com/torvalds/linux/blob/master/arch/x86/include/asm/nospec-branch.h)
- [ret2spec: Speculative Execution Using Return Stack Buffers (Maisuradze & Rossow, CCS 2018)](https://christian-rossow.de/publications/ret2spec-ccs2018.pdf)
- [Spectre Returns! Speculation Attacks using the Return Stack Buffer (Koruyeh et al., USENIX WOOT 2018)](https://www.usenix.org/conference/woot18/presentation/koruyeh)
