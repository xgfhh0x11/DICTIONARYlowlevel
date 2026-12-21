# The code that wasn't there: Reading memory on an Android device by accident (CVE-2022-25664)

> A cache-coherency flaw in the Qualcomm Adreno GPU lets a zero-permission app read stale physical pages — including kernel memory — and bypass KASLR.

## Mechanism

!!! note
    The crossed boundary is **memory confidentiality via coherency**, not memory safety.
    On ARM64 the kernel relies on cache maintenance to guarantee that what the GPU reads
    from physical memory matches what the CPU last wrote. The invariant *"a freshly mapped
    page reads as its current (zeroed) CPU-visible contents"* is broken because the GPU
    accesses physical RAM directly through its MMU/IOMMU, bypassing the CPU cache.

When a region is mapped to the Adreno GPU, the backing pages were "initialized to zero in
the CPU cache only." The cache-flush hooks invoked on the `get_user_pages`
(`IOCTL_KGSL_MAP_USER_MEM`) path are effectively no-ops on ARM64: `flush_anon_page` is
empty and `flush_dcache_page` merely marks a page dirty for *deferred* flushing rather than
synchronizing the cache to physical memory. So the CPU cache holds the new (zero) contents
while **physical memory still holds the previous owner's data** — and the GPU sees the
physical, stale version. Because freed pages cycle through the page allocator, that stale
data "can come from anywhere, another process or kernel." This is an
**[information leak / memory disclosure](../primitive/information-leak-memory-disclosure.md)** with no
memory corruption.

## Walkthrough

High-level reproduction from the GitHub Security Lab advisory and Man Yue Mo's writeup.
Fragments are illustrative only.

1. **Set up a GPU read of stale pages.** A GPU command buffer near a page boundary issues
   a `CP_MEM_WRITE`-style command that reads `num_to_write` words from a source region and
   writes them into an attacker-readable destination buffer. The source is an
   adjacent/just-mapped page whose physical backing still holds stale content.

2. **Harvest the leaked bytes.** After the GPU completes, user space reads the destination
   buffer — exposing whatever physical content the GPU observed. The leak operates at page
   granularity and can be repeated indefinitely with no crash or state corruption.

3. **Steer toward kernel pages (KASLR bypass).** To leak *kernel* data the author shaped
   the page allocator:

??? example "Conceptual KASLR-leak shaping"
    ```text
    io_setup() pages (GFP_HIGHUSER) ── reuse freed kernel SLUB pages
    free a slab page holding kgsl_syncsource_fence objects
        └─ those objects embed pointers to global kernel structures
    GPU-leak the stale page → recover a kernel pointer
        └─ compute KASLR slide from its known symbol offset
    ```

   Freed slab pages are pushed back to the page allocator (flushing per-CPU partial lists),
   then re-handed to the GPU-mappable user allocation, so the stale read lands on former
   kernel slab content.

The bug was found by accident and is purely informational, which makes it an ideal,
low-noise **info-leak / KASLR-defeat primitive** to pair with a separate corruption bug.

## Detection

- **GPU ioctl telemetry:** a zero-permission app issuing repeated `IOCTL_KGSL_MAP_USER_MEM`
  + GPU submit cycles with command buffers straddling page boundaries, especially paired
  with `io_setup`/`GFP_HIGHUSER` allocation churn.
- **Allocator-pressure heuristics:** repeated allocate/free cycles engineered to flush
  per-CPU partial slab lists back to the page allocator, correlated with GPU submissions.
- **Low observability caveat:** because there is no corruption, there are no oops/KASAN
  signals — detection leans on behavioral GPU-usage anomalies, not crashes.
- **Patch-state monitoring:** flag affected Adreno devices below the relevant 2022 patch
  level.

## Mitigation

- **Patch:** Reported Nov 2021; fixed privately April 2022; public disclosure Oct 2022.
  Apply the Qualcomm/Android security update that corrects the cache maintenance.
- **Root cause fix:** ensure pages mapped to the GPU are actually synchronized
  (cache-cleaned/invalidated to the point of coherency) before GPU access, rather than
  relying on ARM64 flush hooks that defer or no-op.
- **Hardening / defense-in-depth:** restrict GPU device-node access for untrusted apps;
  treat KASLR as defeatable and combine with CFI, hardened-usercopy and dedicated-cache
  mitigations so a leak alone does not yield code execution.

## References

- [GHSL-2022-092: Physical memory access by untrusted app in Qualcomm Adreno GPU (CVE-2022-25664)](https://securitylab.github.com/advisories/GHSL-2022-092_Adreno_GPU/)
- [The code that wasn't there: Reading memory on an Android device by accident — GitHub Security Lab (Man Yue Mo)](https://github.blog/2023-02-23-the-code-that-wasnt-there-reading-memory-on-an-android-device-by-accident/)
