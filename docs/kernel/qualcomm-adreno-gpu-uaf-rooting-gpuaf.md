# Qualcomm Adreno GPU UAF rooting GPUAF (CVE-2024-23380)

> A race condition in the Qualcomm Adreno KGSL driver's VBO map/unmap path produces a page use-after-free, chained (with CVE-2024-23373) into arbitrary kernel read/write and Android root — the "GPUAF" technique.

## Mechanism

!!! note
    The Adreno KGSL driver exposes **Virtual Buffer Objects (VBO)**: GPU memory
    objects that can bind/unbind smaller Basic Memory Objects (BMOs) into ranges
    tracked by a red-black tree guarded by a mutex (`ranges_lock`). The invariant
    is that a BMO's reference count and its presence in the VBO range tree stay
    consistent under concurrent operations.

    CVE-2024-23380 is a **race**: the bind path inserts a BMO into the ranges tree
    and then releases `ranges_lock` *before* finishing the physical→virtual
    mapping. A concurrent **unbind** on the same BMO can remove it from the tree
    and drop its reference while the bind is mid-flight. The driver ends up with a
    GPU mapping pointing at memory the kernel already considers unbound — so
    userspace can free those physical pages while the GPU still maps them. The
    result is a **page-level [use-after-free](../primitive/use-after-free.md)**: GPU virtual
    addresses resolve to freed physical frames. CVE-2024-23373 is a companion
    KGSL memory-management flaw used in the same chain.

## Walkthrough

High-level, from the STAR Labs "GPUAF" research (Pan Zhenpeng & Jheng Bing Jhong)
and the Black Hat USA 2024 / DEF CON 32 talks. Reachable from an unprivileged app
with KGSL device access.

??? example "Conceptual race (representative, not a working exploit)"
    ```
    Thread A: bind(BMO -> VBO)        # insert into ranges tree
              unlock(ranges_lock)     # <-- window opens (map not finished)
    Thread B: unbind(BMO)             # remove from tree, drop refcount
    Thread A: ...finish mapping       # maps a BMO kernel thinks is gone
    Userspace: free BMO pages         # GPU still maps freed phys pages -> UAF
    ```

- **Accumulate freed pages** by repeatedly winning the race, building a pool of
  GPU-mapped freed physical memory.
- **Reclaim:** apply memory pressure so the freed pages leave GPU pools and are
  reused by general kernel allocations.
- **Spray** `kgsl_mem_entry` objects into the freed pages so userspace can corrupt
  these descriptor structures (a cross-cache / page-reuse step).
- **Build R/W:** corrupt a `kgsl_mem_entry`'s descriptor fields so it maps
  attacker-chosen kernel physical memory, yielding an
  [arbitrary read](../primitive/arbitrary-read-primitive.md) /
  [arbitrary write](../primitive/arbitrary-write-primitive.md) primitive.
- **Root:** overwrite credentials / disable SELinux enforcement. The technique was
  shown to work even on devices with the latest mitigations, across flagship
  Qualcomm-based phones.

## Detection

- **KGSL ioctl patterns:** tight concurrent bind/unbind loops on the same VBO from
  an unprivileged process, plus deliberate memory pressure, is atypical app
  behavior worth flagging.
- **Patch level:** devices below the Android Security Bulletin level that fixes
  CVE-2024-23380 / CVE-2024-23373 are the core exposure; inventory and update.
- **Kernel logs:** KGSL warnings, GPU page faults, or
  `kgsl_mem_entry`-related anomalies correlated with one app are forensic signals.
- **Post-exploit indicators:** unexpected SELinux mode changes (enforcing →
  permissive) or credential changes shortly after heavy GPU/reclaim activity.

## Mitigation

!!! warning
    The fix tightens locking so the BMO reference and tree state cannot be torn
    down mid-map. Re-audit any path that drops a lock between "insert into
    tracking structure" and "finish the operation" — that gap is the bug.

- **Patch:** apply the Qualcomm Security Bulletin / Android update addressing
  CVE-2024-23380 and CVE-2024-23373.
- **Attack-surface reduction:** restrict which app domains may open KGSL/Adreno
  device nodes via SELinux policy.
- **Hardening:** allocator hardening and page-reuse mitigations raise the cost of
  the reclaim/spray step; see
  [cross-cache attack](cross-cache-attack.md) and
  [slab grooming](slab-grooming.md).

## References

- [A Technical Deep Dive into CVE-2024-23380 — SIT-CyberSecurity](https://sit-cybersecurity.com/a-technical-deep-dive-into-cve-2024-23380-exploiting-gpu-memory-corruption-to-android-root/)
- [The Way to Android Root: Exploiting Your GPU on Smartphone — Black Hat USA 2024 (PDF)](https://i.blackhat.com/BH-US-24/Presentations/REVISED02-US24-Gong-The-Way-to-Android-Root-Wednesday.pdf)
- [GPUAF: Two Methods to Root Qualcomm-Based Android Phones — GBHackers](https://gbhackers.com/two-methods-to-root-qualcomm-based-android-phones/)
