# Guest CR3 / kpgd resolution

> Finding the physical address of a guest's top-level page-table base (CR3 / the kernel page global directory) from outside the guest, so an introspection engine has the root needed to translate any guest virtual address.

## Mechanism

!!! note
    Every x86 address space is rooted in CR3, which holds the *physical* address of
    the top-level paging structure (the PML4 on x86-64, the page global directory /
    PGD on Linux, the DirectoryTableBase on Windows). When a process runs, CR3 is
    loaded with the physical address of that process's PGD; the MMU walks from there
    to translate virtual to physical. To do any virtual-address introspection from
    outside the guest you must first obtain a valid CR3 — without it, a guest
    virtual address is meaningless, since identical VAs in different address spaces
    map to different physical frames.

This is the first bridge across the **semantic gap**: a VMM sees raw physical
frames, not the guest's notion of "this process's address space." Resolving the
*kernel* page directory base (kpgd / the System process's DTB) anchors all
subsequent kernel introspection, because kernel mappings are shared and stable.
From the kpgd an introspection engine can read kernel structures, enumerate
processes, and harvest each process's own CR3 for per-process walks. See
[guest page-table walk](guest-page-table-walk.md) for the translation that
consumes this root.

## Walkthrough

There are two broad sources for a CR3, and tools like LibVMI use both with
fallbacks.

**(a) Architectural read.** If the driver/hypervisor can read a vCPU's registers,
the live CR3 is available directly. Mask the control/attribute bits to get the
table base — only the physical-frame bits matter:

```
pml4_base = CR3 & 0x000FFFFFFFFFF000   # bits MaxPhysAddr:12, low 12 bits cleared
```

This yields *whatever* address space the vCPU is currently in, which may be an
arbitrary process. To get a *stable* anchor you usually want the kernel/System
directory base.

**(b) Heuristic / symbol-based discovery of the kernel directory base.** LibVMI's
Windows path illustrates several methods (it tries them in order with fallbacks):

```
get_kpgd_method0 : scan physical memory for the System process (PID 4) via
                   PsActiveProcessHead, walk the list, read its page-dir base
get_kpgd_method1 : resolve kernel symbol PsInitialSystemProcess, translate it,
                   read DirectoryTableBase from the EPROCESS/_KPROCESS
get_kpgd_method2 : locate the System process (cached or via find_eprocess),
                   read the page directory at offset windows->pdbase_offset
```

The DirectoryTableBase offset itself is looked up by profile, e.g.
`json_profile_lookup(vmi, "_KPROCESS", "DirectoryTableBase", &pdbase_offset)`
(historically near `base+0x18` on older Windows, but version-dependent — do not
hardcode). On Linux the analogous root is `mm->pgd`, the virtual address of the
PGD, converted to physical (`virt_to_phys`) to obtain the CR3 value.

!!! warning
    CR3 identifies an *address space*, not a thread — threads of one process share
    a PGD and thus a CR3. Also, KPTI/meltdown mitigations give the kernel and user
    halves *separate* page-table roots, and KASLR randomizes where the kernel
    directory lives, so naive "read CR3 once" or fixed-offset scans can land on the
    wrong (user) table or miss the kernel root entirely.

## Detection

- A guest cannot directly observe out-of-guest CR3 reads (they happen in VMX root
  with no guest-visible side effect). Indirect tells are introspection-driven
  pauses or [CR-access VM-exit](cr-access-vm-exit.md) /
  [CR3-load exiting](cr3-target-value-matching-cr3-load-exiting.md) being enabled,
  which a timing-sensitive guest might infer from context-switch latency.
- For defenders running the VMM, the authoritative view is the introspection
  engine's own logs of which CR3 values it resolved and how.

## Mitigation

(Anti-introspection perspective; in defensive deployments this primitive is the
*goal*, not a threat.)

- KPTI, KASLR, and per-process address-space randomization raise the cost of
  fixed-offset kpgd scans and force symbol/profile-driven resolution.
- A guest rootkit can desynchronize the structures these heuristics read (unlink
  the System process, forge DirectoryTableBase), so robust engines cross-check
  multiple methods rather than trusting one.
- Defensively, prefer reading CR3 architecturally from the vCPU state plus
  validated kernel symbols over physical-memory scanning, which is more easily
  spoofed.

## References

- [LibVMI — libvmi/os/windows/core.c (get_kpgd_method0/1/2, DirectoryTableBase resolution)](https://github.com/libvmi/libvmi/blob/master/libvmi/os/windows/core.c)
- [Carter Yagemann — Getting the CR3 value for a PID in Linux (mm->pgd, virt_to_phys, CR3 = phys addr of PGD)](https://carteryagemann.com/pid-to-cr3.html)
