# mmap handler undocumented behavior (CVE-2024-44068)

> Samsung's `m2m1shot_scaler0` Exynos driver maps userspace pages into the device's IOMMU but skips `get_page()` for PFNMAP pages while still tearing the mapping down asymmetrically — an unprivileged process can free the backing pages out from under a live I/O-virtual mapping and read/write freed physical memory (an in-the-wild Android 0-day).

## Mechanism

!!! note "Why it works"
    A driver's `mmap`/IOMMU-map path takes *userspace* pages and makes the device
    able to DMA to/from them. Doing this safely requires a **reference-count
    contract**: while the device holds an I/O-virtual mapping to a physical page,
    the kernel must keep that page pinned (`get_page()` raises the refcount), and
    on teardown it must release exactly the references it took (`put_page()`).
    Break the symmetry and you get a **use-after-free**: the page's refcount drops
    to zero and the allocator recycles it while the IOMMU mapping still points at
    it.

    CVE-2024-44068 is precisely that asymmetry, hidden in the *undocumented*
    handling of **PFNMAP** pages. PFNMAP regions are VMAs whose pages are
    driver-managed physical frames (e.g., ION buffers) rather than ordinary
    refcounted page-cache/anon pages — `vm_normal_page()` returns NULL for them.
    The Samsung IOMMU mapping code (in `sysmmu_map_pte`) special-cased them:

    ```c
    if (!pfnmap)
        get_page(pte_page(*pte));   // refcount taken ONLY for normal pages
    else
        mk_lv2ent_pfnmap(ent);      // PFNMAP path takes NO reference
    ```

    The teardown path `exynos_iommu_unmap_userptr()` mirrored this — it only called
    `put_page()` for non-PFNMAP entries. That is internally consistent *only if*
    every page that arrives as "PFNMAP" stays PFNMAP for the lifetime of the
    mapping. The bug is that an attacker can mix page types and race the teardown
    so the driver believes pages are PFNMAP (skips the reference) while they are in
    fact ordinary, freeable userspace pages. The I/O-virtual pages then outlive the
    physical pages they map.

    Why it is exploitable for LPE: the freed physical frames can be reclaimed as
    **kernel page tables**. Writing through the still-live I/O mapping then edits
    page-table entries directly — a **Kernel Space Mirroring Attack (KSMA)** — to
    map kernel memory writable into userspace and run code in a privileged context
    (the in-the-wild chain pivoted through `cameraserver`).

## Walkthrough

!!! warning "Authorized testing only"
    Applies to vulnerable Exynos SoCs (9820/9825/980/990/850/W920) on Android builds
    before SMR-Oct-2024. Test only on devices you own. Details below follow Project
    Zero's root-cause analysis; struct/ioctl specifics are version-dependent.

**1. Open the driver and prepare two allocation types.** The exploit needs both a
**PFNMAP** allocation (ION memory) and **normal anonymous** memory, configured as
a multi-plane image so the driver maps them plane by plane:

```c
int fd = open("/dev/m2m1shot_scaler0", O_RDWR);

// Configure src/dst as V4L2_PIX_FMT_YUV420M (3 planes: Y, Cb, Cr).
// Plane buffers mix ION (PFNMAP) and ordinary userspace pages.
struct m2m1shot task = { /* width/height/format/planes ... */ };
```

**2. Kick off the IOMMU mapping via the ioctl.** `M2M1SHOT_IOC_PROCESS`
(`0xC0C04D00`) drives the m2m scaler: it maps the userspace planes into the
device IOMMU, issues a firmware command, then tears the I/O pages down.

```c
ioctl(fd, M2M1SHOT_IOC_PROCESS, &task);   // begins per-plane sysmmu_map_pte()
```

**3. Win the timing race.** While the driver is mid-mapping, use `mincore()` to
detect when it starts mapping the *second* plane, then immediately `munmap()` the
PFNMAP allocation. Because the PFNMAP path never took a `get_page()` reference,
unmapping releases the backing pages even though the IOMMU still maps them:

```c
// poll residency to learn the driver's progress
unsigned char vec;
while (mincore(plane2, PAGE_SIZE, &vec) == 0 && !(vec & 1)) { /* spin */ }
munmap(pfnmap_alloc, len);   // frees physical pages still mapped in IOMMU
```

**4. Use-after-free through the firmware op.** The driver completes the operation
— the firmware command `M2M1SHOT_OP_CSC_NARROW` copies data through the now-stale
I/O mappings, i.e., into/out of freed physical pages.

**5. Reclaim freed frames as page tables and escalate.** Spray so the freed
physical pages are reused as kernel page tables, then write PTEs through the live
I/O mapping (KSMA) to gain arbitrary kernel R/W and execute in a privileged
process.

```text
On a KASAN/test build, triggering step 4 prints a use-after-free with the
m2m1shot / exynos-iommu free and use stacks — the ground-truth trigger signal.
```

## Detection

- **KASAN** test kernels report `use-after-free` with the `exynos_iommu_*` /
  `m2m1shot` stacks at step 4.
- This was exploited **in the wild**; Google TAG/Project Zero (Xingyu Jin,
  Clément Lecigene) flagged it. On production fleets, monitor for unprivileged
  processes issuing `M2M1SHOT_IOC_PROCESS` with mixed ION/anon multi-plane buffers
  and tight `munmap()` racing.
- Unexpected IOMMU faults or panics in `exynos-iommu` correlated with scaler
  ioctls are a signal.

## Mitigation

- **Patch:** Samsung **SMR-Oct-2024** fixes the reference-counting asymmetry so
  PFNMAP and normal pages are handled consistently on both map and unmap.
- Where the platform allows, restrict access to `/dev/m2m1shot_scaler0` so the
  media-scaler driver is not reachable by arbitrary apps.
- Generic hardening (freelist randomization, page-table protections, KASLR) raises
  the cost of the reclaim/KSMA finisher but does not fix the root refcount bug.

## References

- [Project Zero 0-days In-the-Wild — CVE-2024-44068: Samsung m2m1shot_scaler0 page use-after-free](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2024/CVE-2024-44068.html)
