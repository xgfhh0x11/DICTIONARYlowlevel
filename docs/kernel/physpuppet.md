# PhysPuppet (CVE-2023-23536)

> An unaligned named-entry size in `mach_memory_object_memory_entry_64()` desynchronizes the VM map from the page tables, leaving dangling read/write PTEs on freed physical pages — a physical use-after-free (PUAF) on Apple platforms.

## Mechanism

PhysPuppet is one of `felix-pb`'s `kfd` ("kernel file descriptor") PUAF exploits for iOS/macOS. The bug lives in the Mach VM: `mach_memory_object_memory_entry_64()` lets userspace create a *named entry* whose `size` is **not page-aligned**.

!!! note
    The invariant the kernel must keep is: **the set of mappings described by a `vm_map_entry` and the set of valid PTEs installed in the `pmap` for that range must agree.** Every page covered by a live VM entry is reachable; every page outside any live entry must have its PTEs torn down before the physical page is freed. PhysPuppet breaks that agreement: the named entry is created with an unaligned size (`2P + 1`, where `P` is the page size), so when it is mapped, `vm_map_enter()` rounds the range one way while the per-page fault/teardown logic rounds it another. The end address used by `pmap_remove_options_internal()` has its unaligned "page offset" shifted off, so on unmap **only the first PTE is cleared** and the second page's PTE is left installed. When the named entry is deallocated, `vm_object_reap()` frees the underlying physical pages **without `pmap_disconnect()`**, leaving a writable dangling PTE pointing at a now-free physical page.

The result is a PUAF: a virtual address whose PTE still grants read+write, but whose physical page has been returned to the free list and can be reallocated to hold arbitrary kernel objects.

## Walkthrough

The exploit (`physpuppet_run()` in `kfd`) proceeds in six steps. Conceptually:

```c
// 1. Create a named entry vmne1 with an UNALIGNED size = 2*P + 1
mach_memory_object_memory_entry_64(mach_host_self(),
        /*internal=*/TRUE, /*size=*/ (2*PAGE_SIZE) + 1,
        VM_PROT_READ | VM_PROT_WRITE, MEMORY_OBJECT_NULL, &vmne1);

// 2. Map it -> vm_map_enter() sees unaligned size 1*P + 1
vm_map(..., vmne1, ...);

// 3. Fault in two pages vmp1, vmp2 backed by the same vm_object vmo1
//    (touch both pages so PTEs are installed)

// 4. Unmap. pmap_remove_options_internal() clears only the FIRST PTE;
//    the end address' unaligned offset is shifted off, so vmp2's PTE survives.

// 5. Deallocate the named entry. vm_object_reap() frees vmp1 and vmp2
//    WITHOUT pmap_disconnect() -> dangling R/W PTE on vmp2 (now free).

// 6. Re-map a covering vm_map_entry so process exit does not panic.
```

After step 5 the process holds a [PUAF primitive](puaf-primitive.md): a user VA that reads and writes a freed physical page.

??? example "Turning the PUAF into kernel R/W"
    `kfd` reclaims the dangling pages with kernel objects and scans them through the dangling PTE:

    - `krkw_helper_grab_free_pages()` pins the freed pages, then a spray (e.g. sockets / `kqworkloop` / `fileproc`) lands a target object on a PUAF page.
    - The exploit scans for a recognizable object, corrupts a non-PAC'd pointer in it, and uses a syscall to read/write through the corruption (`kread`/`kwrite`), bootstrapping arbitrary kernel R/W.

## Detection

- Audit `mach_memory_object_memory_entry_64()` / named-entry creation for sizes that are not page-multiples.
- Unexpected kernel panics in `pmap_remove`/`vm_object_reap` on affected builds can indicate exploitation attempts.

## Mitigation

- Fixed by Apple in iOS 16.3 / macOS 13.2 (CVE-2023-23536) by validating/aligning the named-entry size so the VM map and pmap stay in sync.
- The general PUAF class is contained by `zone_require()` (which blocks forged kernel pointers, "similar impact to data-PAC") and by PPL/SPTM physical-page protections on newer Apple silicon.

## References

- [felix-pb, kfd PhysPuppet writeup](physpuppet.md)
- [CVE-2023-23536 (Apple HT213605 et al.)](https://github.com/felix-pb/kfd)
