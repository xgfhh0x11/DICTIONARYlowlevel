# CrossTalk / SRBDS (CVE-2020-0543)

> Special Register Buffer Data Sampling: instructions like RDRAND/RDSEED/EGETKEY read from an offcore staging buffer shared by all cores, letting an attacker on one core leak randomness and SGX keys generated on another core.

## Mechanism

A handful of complex, microcoded instructions do not produce their result purely on-core. They issue **offcore requests** to a small **staging buffer that is global to the whole package** — shared across every CPU core. That buffer caches recent offcore results: digital-RNG output for `RDRAND`/`RDSEED`, SGX key material for `EGETKEY`, and other vendor data (e.g. some `CPUID` leaves).

!!! note
    Microarchitectural Data Sampling (MDS/RIDL) showed that stale data in *per-core* fill buffers can be transiently sampled. CrossTalk adds the key observation that the **staging buffer is shared across cores**: after a victim's `RDRAND` completes on one core, its value lingers in that global buffer, flows back through an attacker core's line fill buffer, and becomes samplable there. This breaks the standard defense of scheduling mutually distrusting code onto *separate physical cores* — that no longer isolates these secrets. The invariant SRBDS violates: "a value an instruction returns to its own core stays on that core."

## Walkthrough

The attacker turns the shared buffer into a cross-core leak.

1. **Map the primitive.** Fuzz instructions to find which ones perform offcore reads that populate the staging buffer (RDRAND, RDSEED, EGETKEY, certain CPUID leaves).
2. **Build the sampler.** Combine a staging-buffer-touching instruction with a faulting/transient load and a `FLUSH+RELOAD` cache channel, RIDL/MDS-style, to read buffer contents.
3. **Wait for the victim.** A victim on another core executes `RDRAND`/`RDSEED` (or `EGETKEY`), depositing its secret into the shared buffer.
4. **Sample across cores.** Read the staging buffer from the attacker core to recover the just-generated value.

??? example "Demonstrated impact"
    VUSec recovered an entire **ECDSA private key from a victim SGX enclave running on a different core**, after a single signing operation that consumed `RDRAND` randomness — showing the leak is practical, not just theoretical.

!!! warning
    This is a distinct disclosure from the general `crosstalk` write-up's framing; here the focus is the SRBDS root cause and the official identifiers. Affected parts span several Intel client and some server generations; check Intel's affected-processor list for a given SKU rather than assuming.

## Detection

Like other MDS variants, there is no clean architectural signal; high-rate faulting-load or TSX-abort patterns can be heuristically flagged but are not specific.

## Mitigation

Intel microcode (released June 9, 2020) **locks the memory bus while the staging buffer is updated and clears the buffer's contents before unlocking**, so `RDRAND`, `RDSEED`, and `EGETKEY` results can no longer be cross-core sampled. The serialization carries a measurable performance cost on those instructions, and the fix covers only that specific set.

## References

- [CrossTalk / SRBDS — VUSec project page](https://www.vusec.net/projects/crosstalk/)

See also the existing `crosstalk` entry for a complementary description of the same attack.
