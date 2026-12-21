# Meltdown-NM

> LazyFP / Lazy FP State Restore (CVE-2018-3665): when lazy FPU context switching leaves the TS bit set, touching FPU/SIMD state raises a device-not-available #NM exception — but the transient window leaks the *previous* process's FPU/SIMD registers, including AES-NI key material.

## Mechanism

!!! note "Why it works"
    To avoid saving/restoring the large FPU/SIMD register file on every context
    switch, some operating systems use **lazy FPU switching**: instead of
    restoring the new task's FPU state immediately, they set the **TS
    (Task-Switched) bit** in `CR0`. The first FPU/SIMD instruction the new task
    executes then faults with **#NM (device-not-available)**, and the #NM handler
    swaps in the correct state on demand.

    Meltdown-NM is the `#NM` leaf of the Canella et al. taxonomy ("Meltdown-NM /
    FPU Register Bypass"). The LazyFP invariant: **the #NM fault is handled
    lazily**. As the LazyFP authors put it, the attack works on processors that
    *"transiently execute FPU or SIMD instructions that follow an instruction
    generating the fault indicating the first use of FPU or SIMD instructions."*
    In that transient window the FPU/SIMD register file **still holds the previous
    task's contents** (they have not yet been swapped out), so the attacker's
    transient instructions read the *victim's* registers and encode them into the
    cache before the #NM retires.

This is a cross-process leak of register state, not memory. It is especially
dangerous because **the x86 FPU/SIMD registers are reused for cryptography**:
the AES-NI instructions operate on XMM registers, so AES round keys, and any
MMX/SSE/AVX data of another process, can be recovered. The window can also be
opened in the *shadow of a mispredicted branch* rather than by an actual #NM,
so no architectural fault is even required.

## Walkthrough

```c
// Conceptual Meltdown-NM / LazyFP. Real PoC: Stecklina & Prescher (arXiv:1806.07480)
// Precondition: OS uses lazy FPU switch; TS bit set => FPU access raises #NM,
// but the FPU file still holds the *previous* process's registers.
// Run under fault suppression (signal handler) or a mispredicted-branch shadow.
__m128i v = _mm_load_si128(xmm_state);   // transient read of victim's XMM (e.g. AES key)
uint8_t b = ((uint8_t*)&v)[0];
(void)probe[b * 4096];                    // encode one byte into cache state
// decode: time probe[i*4096]; fastest line index == leaked byte
```

1. **Force lazy state.** After a context switch from the victim, the TS bit is
   set and the victim's FPU/SIMD registers remain resident.
2. **Transiently touch FPU/SIMD state** (e.g. an SSE/AVX read) so #NM is raised
   but the value is forwarded transiently.
3. **Encode + Flush+Reload** each byte of the leaked register through a probe
   array; reconstruct the victim's XMM/YMM contents (e.g. an AES-NI key).

??? example "Classification / disclosure facts"
    ```text
    Taxonomy leaf : Meltdown-NM  (exception = #NM, device-not-available)
    Aliases       : LazyFP, Lazy FP State Restore
    CVE           : CVE-2018-3665
    Advisory      : INTEL-SA-00145
    Disclosed     : 13 June 2018 (Stecklina & Prescher; Amazon / Cyberus / SYSGO)
    Affected      : Intel Sandy Bridge and newer; AMD not affected.
    Leaked        : other process's FPU/SIMD registers (MMX/SSE/AVX),
                    including AES-NI key material.
    ```

## Detection

No architectural trace in the victim. The reliable signal is configuration, not
runtime: a system is exposed only if the OS/VMM actually uses **lazy** FPU
switching. Kernels defaulting to eager restore (or with `eagerfpu=on`) are not
exploitable, so detection reduces to auditing the FPU-switch policy in use.

## Mitigation

- **Eager FPU state restore.** Intel's recommendation (INTEL-SA-00145) is to
  *"utilize Eager FP state restore in lieu of Lazy FP state restore"* — always
  save/restore the FPU/SIMD file at context-switch time so the register file
  never transiently holds another process's secrets. This is a **software /
  OS-level** fix requiring no microcode.
- Linux exposes this via the eager-FPU path (`eagerfpu=on` on kernels ≥ 3.7);
  modern kernels removed lazy FPU entirely. The LazyFP authors conclude that
  *"lazy FPU context switching is a dangerous optimization that needs to be
  turned off in all operating systems."*
- **KPTI is irrelevant:** this is a register leak independent of kernel-memory
  page-table isolation.

## References

- [LazyFP: Leaking FPU Register State using Microarchitectural Side-Channels (Stecklina & Prescher, arXiv:1806.07480)](https://arxiv.org/abs/1806.07480)
- [Lazy FP state restore (CVE-2018-3665) — overview](https://en.wikipedia.org/wiki/Lazy_FP_state_restore)
- [A Systematic Evaluation of Transient Execution Attacks and Defenses (Canella et al., USENIX Security 2019)](https://gruss.cc/files/transientsok.pdf)
- [arXiv:1811.05441 — A Systematic Evaluation of Transient Execution Attacks and Defenses](https://arxiv.org/abs/1811.05441)
