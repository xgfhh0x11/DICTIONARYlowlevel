# Zenbleed

> Speculative use-after-free of the vector register file on AMD Zen 2, leaking ~30 KB/s of cross-context data via a mispredicted `vzeroupper` (CVE-2023-20593).

## Mechanism

!!! note
    Zen 2 tracks `YMM`/`ZMM` upper halves with a "z-bit" optimization: when
    the upper bits of a vector register are known to be zero, the core sets a
    flag instead of allocating and writing physical register-file storage.
    `vzeroupper` is the instruction that zeroes those upper bits, so it flips
    the relevant z-bits and frees the backing physical registers.

    The bug is **incorrect recovery from a mispredicted `vzeroupper`**. If
    `vzeroupper` executes speculatively on a wrong branch path and is then
    rolled back, the core fails to undo the register-file bookkeeping it
    performed. The physical registers it "freed" remain referenced by the
    architectural state — a microarchitectural **use-after-free** of register
    file slots. The recovered register then reads whatever value now lives in
    that physical slot, which may be data written by *another* thread, process,
    VM, or hyperthread sharing the same physical core, because the vector
    register file is a shared resource.

Because the leak is the standard architectural register read (not a transient
covert channel that must be decoded), there is no Flush+Reload step: the stolen
bytes appear directly in a `YMM` register. Disabling SMT does **not** close the
hole, since the stale data can also come from earlier execution contexts on the
same logical thread.

## Walkthrough

!!! warning
    Run only on hardware you own/are authorized to test. This documents the
    public, patched defect for defensive understanding.

The disclosed trigger forces the core to speculate past a `vzeroupper` and
mis-recover. The conceptual instruction sequence published by the researcher is:

```asm
; precondition: set up a register-rename / merge dependency
vcvtsi2sd  xmm0, xmm0, rax      ; activates the merge optimization path
vmovdqa    ymm0, ymm1           ; forces a register rename of the ymm register
jcc        overzero             ; conditional branch the core mispredicts
vzeroupper                      ; speculatively executed, then rolled back
overzero:
; on mis-recovery, ymm0's upper half now aliases a stale physical register
```

To turn one trigger into a continuous leak, the gadget is run in a tight loop
and the recovered `YMM` lanes are scanned for secret-looking bytes:

```c
// pseudo-loop (illustrative)
for (;;) {
    trigger_zenbleed();        // the asm sequence above
    read_ymm_register(buf);    // upper lanes contain leaked physical-RF data
    scan_for_secrets(buf);     // e.g. observe key/login material in flight
}
```

??? example "Expected behavior"
    Running the loop on an unpatched Zen 2 part yields a stream of data the
    attacker never wrote — bytes that belonged to concurrent or recent
    workloads on the same physical core. The original disclosure measured a
    throughput of roughly **30 KB per core per second**, enough to recover
    passwords and cryptographic keys as they transit registers (e.g. during a
    login). On a patched core (microcode or `DE_CFG[9]` chicken bit set) the
    upper lanes read back as deterministic zeroes.

## Detection

The primitive is mostly silent (no faults, no cache decode loop), so direct
detection is hard. The realistic signals are environmental: workloads pinning a
core and executing unusual high-rate `vzeroupper`/AVX rename sequences, and
firmware/microcode attestation showing whether the AMD fix is present.

## Mitigation

- AMD microcode updates fix the mis-recovery.
- Software workaround before/without microcode: set the **`DE_CFG[9]`** chicken
  bit (MSR `0xC0011029`) on every core, which disables the faulty optimization.
- **Disabling SMT is insufficient.** The leak persists across non-SMT contexts.

## References

- [Zenbleed (CVE-2023-20593) — Tavis Ormandy / Google Project Zero](https://lock.cmpxchg8b.com/zenbleed.html)
