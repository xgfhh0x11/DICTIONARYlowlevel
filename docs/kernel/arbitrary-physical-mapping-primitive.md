# Arbitrary physical mapping primitive (One Byte / dart)

> A one-byte heap corruption of a `vm_map_copy` type discriminator causes the XNU kernel to interpret attacker-controlled inline data as a linked list of fake `vm_map_entry` objects, ultimately calling `pmap_enter_options()` with an attacker-supplied physical page number and producing an arbitrary physical-to-virtual mapping inside the exploit process.

## Mechanism

!!! note
    XNU's `vm_map_copy` structure carries a `type` field at offset 0x00 that selects one of three interpretations of the union body:

    | Value | Meaning | Union interpretation |
    |-------|---------|---------------------|
    | 1 | `ENTRY_LIST` | linked list of `vm_map_entry` objects |
    | 2 | `OBJECT` | single `vm_object_t` reference |
    | 3 | `KERNEL_BUFFER` | inline byte array (`kdata[]`) |

    A **one-byte overflow** that changes type `3 → 1` causes `vm_map_copyout_internal()` to walk the inline `kdata` as though it were a doubly-linked list of real `vm_map_entry` objects.  When a fake entry has `wired_count != 0`, the kernel calls `vm_fault_enter()` → `pmap_enter_options()`.  On ARM, **no further validation of the supplied physical page number is performed** before the translation table entry is written (`pmap.c` source, confirmed by Brandon Azad).  The result: any physical page the attacker names (that is not PPL-protected, a page-table page, or a DART I/O address) is mapped at a user-controlled virtual address with attacker-chosen protections — a clean arbitrary **physical read/write** primitive.

    From there the exploit maps physical pages belonging to the kernelcache image.  The **AMCC (Apple Memory Controller)** register `RORGNBASEADDR` at known physical address `0x200000680` leaks the physical base of the kernelcache, bypassing KASLR in physical space.  The attacker then maps `sysctl_oid` structures, redirects `oid_arg1` pointers, and abuses sysctl node `{0,3}` (name2mib) to synthesise arbitrary virtual kernel reads and writes.

    The vulnerability was **CVE-2020-3837** (oob_timestamp, a separate heap overflow that provides the initial one-byte overflow opportunity into a neighbouring `vm_map_copy`).  The physical-mapping technique itself is generic and independent of how the one-byte corruption is delivered.

## Walkthrough

Based on Brandon Azad's Project Zero post "One Byte to rule them all" (July 2020), targeting iOS 13.3 / A13.

**Step 1 — Obtain one-byte vm_map_copy type corruption**

The oob_timestamp vulnerability (CVE-2020-3837) triggers an off-by-one write on a heap allocation that neighbours a `vm_map_copy` object.  The first byte — the `type` field — is changed from `3` (KERNEL_BUFFER) to `1` (ENTRY_LIST):

```
Before:  vm_map_copy { type=3, offset=X, size=Y, kdata=[...attacker bytes...] }
After:   vm_map_copy { type=1, offset=X, size=Y, hdr.links=<fake vm_map_entry ptr> }
                       ^^^^ changed by 1-byte overflow
```

**Step 2 — Craft fake vm_map_entry chain in controlled memory**

The `kdata` region (now interpreted as ENTRY_LIST) is filled with fake `vm_map_entry` structs.  Key fields:

```c
struct fake_vm_map_entry {
    // vm_map_links (must form valid sentinel)
    struct vm_map_entry *vme_prev;
    struct vm_map_entry *vme_next;  // points to sentinel to end list

    vm_map_offset_t vme_start;      // target VA in exploit process
    vm_map_offset_t vme_end;
    // ... padding ...

    uint16_t        wired_count;    // must be != 0 to enter fault path
    // VME_OBJECT / VME_OFFSET macros read object/offset from bitfield

    // Embedded vm_object_t → vm_page_t chain:
    // vm_page_lookup(object, offset) must return a fake vm_page
    // whose phys_page field = TARGET_PHYS_PAGE_NUMBER
};
```

**Step 3 — Deliver corrupted vm_map_copy via OOL memory descriptor**

The corrupted `vm_map_copy` is sent as an out-of-line memory descriptor inside a Mach message to a receive port the attacker controls:

```c
mach_msg_ool_descriptor_t ool = {
    .address    = corrupted_copy,
    .size       = sizeof(corrupted_copy),
    .deallocate = FALSE,
    .copy       = MACH_MSG_VIRTUAL_COPY,
    .type       = MACH_MSG_OOL_DESCRIPTOR,
};
// Sending this message causes kernel to call vm_map_copyout_internal()
// with our corrupted vm_map_copy, traversing the fake entry list.
```

**Step 4 — pmap_enter_options() maps arbitrary physical page**

Inside `vm_map_copyout_internal`, for each entry with `wired_count != 0`:

```c
// (simplified from osfmk/vm/vm_map.c)
m = vm_page_lookup(VME_OBJECT(entry), VME_OFFSET(entry));
// m->phys_page == TARGET_PHYS_PAGE_NUMBER (attacker-controlled)
vm_fault_enter(m, dst_map->pmap, target_va, VM_PROT_READ|VM_PROT_WRITE, ...);
// -> pmap_enter_options(pmap, target_va, TARGET_PHYS_PAGE_NUMBER, ...)
// ARM pmap.c: no further validation of phys_page before TTE write
```

Physical page `TARGET_PHYS_PAGE_NUMBER` is now accessible at `target_va` in userspace.

**Step 5 — Find kernelcache via AMCC register**

Map the AMCC register page (physical address `0x200000680`):

```c
uint64_t amcc_phys  = 0x200000680ULL;
uint64_t amcc_va    = map_phys_page(amcc_phys);        // using primitive above
uint64_t kc_phys_base = *(uint64_t*)(amcc_va + RORGNBASEADDR_OFFSET);
// kc_phys_base = start of lockdown region containing kernelcache
```

KASLR in physical space is only ~32 MB of entropy on A13; scanning from `kc_phys_base` locates the Mach-O header.

**Step 6 — Synthesise virtual kernel R/W via sysctl hijack**

Map kernelcache pages, locate `sysctl_oid` nodes:

```c
// Overwrite oid_arg1 of a sandbox-accessible sysctl node
// to point to target kernel address.
// Read via: sysctl(OID_PATH, NULL, &buf, &len, NULL, 0)
// Write via: sysctl node {0,3} (sysctl.name2mib) undocumented behaviour
```

Expected outcome: caller gains a function pair `kernel_read64(addr)` / `kernel_write64(addr, val)`.

## Detection

- Kernel panic with backtrace through `vm_map_copyout_internal` → `vm_fault_enter` accessing an unexpected physical address.
- Anomalous `mach_msg` patterns involving OOL descriptors from a sandboxed process followed by access to physical-range memory.
- PPL violation logs if the attacker attempts to map page-table pages (PPL will panic on ARM).

## Mitigation

- **PPL (Page Protection Layer)**: protects kernelcache and page-table physical pages from being mapped; limits the impact of the primitive but does not eliminate it.
- **zone_require**: requiring that `vm_map_copy` allocations originate from the correct zone would detect the type-confusion earlier.
- **DART I/O protection flags** in `pmap-io-ranges` devicetree property prevent IOMMU register pages from being mapped.
- **Fix**: validate the `type` field in `vm_map_copyout_internal` before dispatching; add size/bounds checks on ENTRY_LIST traversal.

## References

- [Brandon Azad / Project Zero — "One Byte to rule them all" (July 2020)](https://projectzero.google/2020/07/one-byte-to-rule-them-all.html)
- [A survey of recent iOS kernel exploits — Project Zero (June 2020)](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [Trigon: developing a deterministic kernel exploit for iOS — Alfie CG (2025)](https://alfiecg.uk/2025/03/01/Trigon.html)
