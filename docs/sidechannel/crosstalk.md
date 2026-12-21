# CrossTalk

> Leaks RDRAND/RDSEED/EGETKEY output across CPU cores via an undocumented shared offcore "staging buffer" (CVE-2020-0543, SRBDS).

## Mechanism

Certain complex microcoded instructions — notably `RDRAND`, `RDSEED`, and `EGETKEY` — do not read their result purely on-core. They issue *offcore* requests to a microarchitectural **staging buffer that is shared across all cores**, and that buffer retains data from previously executed such instructions (DRNG random numbers, BootGuard hashes, etc.).

!!! note
    Data flows from the global staging buffer back through a core's per-core **line fill buffer (LFB)**, where MDS/RIDL-style transient sampling can read it. Because the buffer is shared, an attacker on a *different physical core* can leak a victim's secrets — breaking the assumption that scheduling mutually distrusting code on separate cores is safe. The invariant: after a victim's `RDRAND` completes, its value lingers in the cross-core staging buffer and is samplable.

## Walkthrough

1. **Profile.** Fuzz x86 instructions to discover which ones touch the staging buffer.
2. **Prime the primitive.** Issue a staging-buffer-leaking instruction plus a faulting/transient load, sampling buffer contents into a `FLUSH+RELOAD` cache channel (RIDL/MDS-style).
3. **Synchronize.** Arrange for the victim on another core to execute `RDRAND`/`RDSEED`.
4. **Sample.** Read the staging buffer to recover the just-generated value.

VUSec leaked an entire ECDSA private key from a victim SGX enclave on a separate core after a single signing operation that consumed `RDRAND` randomness.

## Detection

As with other MDS variants, high-rate faulting-load / TSX-abort patterns can be heuristically flagged, but there is no clean architectural signal.

## Mitigation

Intel microcode (June 9, 2020): the SRBDS mitigation **locks the memory bus around updates to the staging buffer and clears its contents before unlocking**, so `RDRAND`/`RDSEED`/`EGETKEY` results can no longer be cross-core sampled. The fix covers those specific instructions only.

## References

- [CROSSTalk — VUSec](https://www.vusec.net/projects/crosstalk/)
