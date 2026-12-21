# Page Table Manipulation (SMEP/SMAP defeat via PTE rewrite)

> A bug-class note: once an attacker can write page-table entries (directly, or via a kernel write primitive), SMEP/SMAP/W^X collapse — because those defenses are *expressed through* the very PTE bits being rewritten.

## Mechanism

!!! note
    SMEP, SMAP and kernel W^X are not standalone fences — they are **interpreted
    against page-table-entry permission bits** by the MMU on every access. SMEP
    refuses to execute a page whose PTE has the *user* (U/S) bit set while in
    supervisor mode; SMAP refuses to read/write such a page; W^X
    (`CONFIG_STRICT_KERNEL_RWX`) marks code pages non-writable and data pages
    non-executable. The kernel self-protection docs state the rule plainly:
    *"code is not writable, data is not executable, and read-only data is
    neither writable nor executable,"* and *"any areas of the kernel with
    executable memory must not be writable."* The defender's invariant is
    therefore **page-table integrity**: the permission bits, and the page-table
    pages that hold them, must themselves be immutable from a corruption
    primitive. If an attacker can flip a PTE — clear U/S on a user page (making
    it is no longer "user" and passes SMEP), set the writable bit on kernel text,
    or clear NX — the hardware faithfully enforces the *attacker's* policy. The
    check did not fail; its input was rewritten.

This is why page-table pages are a high-value target: a single PTE write can
turn a userland page into a kernel-executable one, neutralizing SMEP without
ever touching CR4.

## Walkthrough

A representative chain (conceptual; the corruption primitive is assumed
pre-existing):

```text
1. attacker has a kernel arbitrary-write (or controls a PTE-sized field)
2. locate the PTE backing a user-controlled page (or kernel text)
3. rewrite the entry:
     - clear _PAGE_USER   -> page no longer "user" -> SMEP/SMAP stop policing it
     - set   _PAGE_RW     -> kernel text becomes writable (defeats W^X)
     - clear _PAGE_NX     -> data page becomes executable
4. the MMU now enforces the rewritten permission; control/data flow proceeds
```

Related published variants treat page-table *data* itself as the target rather
than code pointers: see
[Dirty Pagetable](../kernel/dirty-pagetable-page-table-data-only-attack.md) and
[set_memory_x page-table attack](../kernel/set-memory-x-page-table-attack.md),
which reach kernel-controlled mappings without classic code-pointer hijacking.
The [ret2dir](../kernel/ret2dir.md) result is the dual problem: rather than
rewriting a PTE, it abuses an *existing* benign kernel mapping (the physmap
direct map) that is already a *"synonym"* of an attacker-controlled user page,
*"circumventing checks that distinguish user from kernel addresses."*

**Verifying the defense is on (defender side):**

```text
# W^X / strict RWX present in config
CONFIG_STRICT_KERNEL_RWX=y
CONFIG_STRICT_MODULE_RWX=y
# CPU features that the PTE bits feed into
grep -o 'smep\|smap' /proc/cpuinfo   # SMEP/SMAP supported & enabled
```

## Detection

- **Integrity monitoring of page-table pages**: hypervisor-/IOMMU-assisted
  watchpoints on page-table page frames, or periodic hashing of kernel text and
  its PTEs, surface unexpected `_PAGE_RW`/`_PAGE_NX`/`_PAGE_USER` transitions.
- **Invariant auditing**: a kernel page that is both writable and executable, or
  a "user" page mapped executable in supervisor context, is by definition a
  W^X / SMEP violation and should never occur on a hardened kernel.
- **Allocator/ownership signals**: ret2dir-style abuse shows up as kernel
  accesses landing on physmap aliases of user frames — observable to an
  exclusive-ownership scheme that knows which frames are user-owned.

## Mitigation

- **Make page tables read-only to the kernel data path.** Hardening that marks
  page-table pages and critical tables (IDT/GDT/syscall table) read-only forces
  any rewrite through an explicit, auditable path rather than a stray write —
  this is exactly what
  [PaX KERNEXEC](pax-kernexec.md) does by setting *"page tables read-only."*
- **Keep U/S meaningful end-to-end** with SMEP/SMAP and KPTI, so the bits the
  MMU reads are not the only line of defense; software equivalents
  [PaX UDEREF](pax-uderef.md) enforce the user/kernel split even where a PTE bit
  is bypassed.
- **Deny the underlying write.** PTE rewrite needs a kernel write primitive;
  allocator hardening, hardened usercopy, and CFI raise the bar to obtaining
  one. For the physmap-synonym variant, eliminate the implicit alias with
  [eXclusive Page Frame Ownership](exclusive-page-frame-ownership.md).

## References

- [Kernel Self-Protection — The Linux Kernel documentation](https://www.kernel.org/doc/html/latest/security/self-protection.html)
- [ret2dir: Rethinking Kernel Isolation (USENIX Security 2014)](https://cs.brown.edu/~vpk/papers/ret2dir.sec14.pdf)
- [PaX KERNEXEC documentation (grsecurity)](https://pax.grsecurity.net/docs/kernexec.txt)
