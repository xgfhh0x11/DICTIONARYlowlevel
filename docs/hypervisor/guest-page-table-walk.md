# Guest page-table walk (GVA->GPA software translation)

> Emulating the MMU in software from outside the guest: starting at the guest CR3, decode the virtual address into PML4/PDPT/PD/PT indices and follow each level's entry to resolve a guest virtual address to a guest-physical address.

## Mechanism

!!! note
    Hardware paging translates a virtual address by walking a tree of tables rooted
    at CR3. An introspection engine that owns guest physical memory but not the
    guest's CPU state must *reproduce* this walk in software to make sense of any
    guest virtual address. The invariant it relies on is that the x86-64 paging
    format is fixed and architectural: a 48-bit canonical VA is sliced into four
    9-bit indices plus a 12-bit offset, and each table is 512 eight-byte entries.
    Given the root (CR3 — see
    [guest CR3 / kpgd resolution](guest-cr3-kpgd-resolution.md)) and the ability to
    read guest-physical frames, the engine can deterministically resolve GVA -> GPA.

This is the second half of bridging the **semantic gap**: CR3 gives the root,
the walk gives the mapping. It is pure software emulation of the MMU — no guest
cooperation, no agent inside the guest. (Under virtualization the *true* path is
two-dimensional — guest tables produce a GPA, which EPT then translates to a host
physical address — but the introspection engine typically reads guest-physical
frames directly, so it walks only the guest tables to land on a GPA.)

## Walkthrough

**Address decomposition (4 KB pages, x86-64).** For a virtual address `va`:

```
PML4 index = (va >> 39) & 0x1FF      # bits 47:39
PDPT index = (va >> 30) & 0x1FF      # bits 38:30
PD   index = (va >> 21) & 0x1FF      # bits 29:21
PT   index = (va >> 12) & 0x1FF      # bits 20:12
offset     =  va        & 0xFFF      # bits 11:0
```

**The walk.** Each level: take the table's physical base, add `index * 8` (entries
are 8 bytes — equivalently shift the index left by 3), read the 8-byte entry, check
Present, and take its frame bits as the next table's base.

```
pml4_base = CR3 & 0x000FFFFFFFFFF000

pml4e = read_gpa(pml4_base + pml4_index*8)
        if not (pml4e & 1): fault          # Present bit
pdpt_base = pml4e & 0x000FFFFFFFFFF000

pdpte = read_gpa(pdpt_base + pdpt_index*8)
        if not (pdpte & 1): fault
        if (pdpte & PS):  gpa = (pdpte & ~((1<<30)-1)) | (va & ((1<<30)-1))  # 1 GiB page
pd_base = pdpte & 0x000FFFFFFFFFF000

pde  = read_gpa(pd_base + pd_index*8)
        if not (pde & 1): fault
        if (pde & PS):   gpa = (pde & ~((1<<21)-1)) | (va & ((1<<21)-1))     # 2 MiB page
pt_base = pde & 0x000FFFFFFFFFF000

pte  = read_gpa(pt_base + pt_index*8)
        if not (pte & 1): fault
page_frame = pte & 0x000FFFFFFFFFF000
gpa = page_frame | offset                                                   # 4 KiB page
```

The `PS` (page-size) bit short-circuits the walk at the PDPT (1 GiB) or PD (2 MiB)
level; otherwise the full four-level walk yields a 4 KiB frame. Each level costs one
guest-physical read, so a cold 4 KiB translation is four reads — the software analog
of the hardware page walk.

!!! warning
    Software walks must honor the same edge cases as the MMU or they desync from
    reality: large-page (`PS`) entries, the canonical-address requirement (bits
    63:48 sign-extend bit 47), KPTI's split user/kernel roots, and NX/permission
    bits. They also race with the live guest — the guest can modify a page table
    between the engine reading two levels (a TOCTOU window), so a consistent
    snapshot or paused vCPU is needed for trustworthy results.

## Detection

- The walk is entirely passive reads of guest-physical memory from VMX root; it
  produces no guest-visible architectural state and is not directly detectable by
  the guest.
- A guest can only infer introspection indirectly (e.g. context-switch latency if
  walks are driven by [CR3-load exiting](cr3-target-value-matching-cr3-load-exiting.md)),
  not the walk itself.

## Mitigation

(Defensively this walk is the introspection *capability*; the "mitigation" view is
anti-introspection.)

- A guest rootkit can forge or rapidly mutate page-table entries to mislead a
  naive walker; robust engines snapshot tables, pause the vCPU, or re-validate.
- Honor every paging feature (large pages, NX, KPTI, canonical checks) so a guest
  cannot hide a mapping the hardware would honor but a buggy walker would skip.
- Pair the walk with [guest-state reconstruction](guest-state-reconstruction.md)
  to interpret the resolved frames in context rather than trusting raw bytes.

## References

- ["Paging Under AMD64" — bit ranges (PML4 47:39, PDPT 38:30, PD 29:21, PT 20:12, offset 11:0), CR3->PML4 base, index*8 entry addressing](https://queazan.wordpress.com/2013/12/21/paging-under-amd64/)
