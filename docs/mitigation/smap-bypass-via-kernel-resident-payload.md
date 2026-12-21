# SMAP Bypass via Kernel-Resident Payload

> When SMAP forbids the kernel from touching user pages, attackers stop dereferencing user memory entirely and instead place controlled data/code in kernel-accessible memory (physmap, module region) so no SMAP fault is ever raised.

## Mechanism

!!! note
    Conceptual: WHY it works, the invariant/theory.

    Supervisor Mode Access Prevention (SMAP) is an x86 CPU feature gated by
    `CR4.SMAP` (bit 21). When enabled, any supervisor-mode (ring 0) *data*
    access to a page marked user-accessible (`U/S=1` in the PTE) raises a fault
    — unless the `AC` (Alignment Check / Access Control) flag in `RFLAGS` is
    set. The kernel toggles `RFLAGS.AC` with the `STAC` ("set AC") and `CLAC`
    ("clear AC") instructions: legitimate user-memory accessors such as
    `copy_from_user`/`copy_to_user` first call `access_ok()` to confirm the
    pointer is in the user range, then `STAC`, perform the copy, and `CLAC`.
    Outside those windows the kernel must never dereference a user pointer.

    SMAP therefore kills the classic exploitation primitive of "point a
    corrupted kernel function pointer at a user-space buffer holding a ROP chain
    or shellcode" — the very first fetch from that user page faults. On modern
    kernels `CR4.SMAP` is also **pinned**, so simply ROP-ing a write to `CR4` to
    clear bit 21 is blocked.

    The *kernel-resident payload* strategy sidesteps SMAP rather than disabling
    it: if the controlled data already lives at an address the kernel is allowed
    to read/execute, no `U/S=1` page is ever touched and `RFLAGS.AC` is
    irrelevant. The two canonical sources of such memory are:

    - The **physmap / direct map** (`ret2dir`): every physical page, including
      attacker-sprayed user pages, is also linearly mapped into kernel space at
      a *supervisor* alias. Reaching the chain through that kernel alias does
      not trip SMAP. (See [stack-pivot-into-physmap-direct-map](stack-pivot-into-physmap-direct-map.md).)
    - The **module region or other writable kernel mappings**: using a
      page-table write primitive, remap a user virtual address onto kernel
      memory and stage shellcode there, so execution stays in supervisor pages.

## Walkthrough

A representative chain (from a teaching write-up) avoids user-pointer
dereference end to end:

1. **Spray controlled data into the kernel via physmap.** Allocate many user
   pages and force them resident so their physical frames — and thus their
   kernel direct-map aliases — hold known content:

   ```c
   for (int i = 0; i < N; i++) {
       void *p = mmap(NULL, PAGE_SIZE, PROT_READ | PROT_WRITE,
                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_POPULATE, -1, 0);
       memcpy(p, payload, PAGE_SIZE);   /* MAP_POPULATE faults pages in now */
   }
   ```

   The kernel can now read this attacker data through its physmap alias without
   ever issuing a SMAP-checked user access.

2. **Locate page tables in physmap.** Scan the direct map for the current
   process's PGD by its signature — e.g. a page containing 256 consecutive
   entries whose low byte matches the kernel PTE flag pattern (`0x67`) with the
   most-significant (NX/present-derived) bit set.

3. **Manipulate the PTEs.** With the PGD found, rewrite entries so a chosen user
   virtual address (the write-up uses `0xdead000`) maps onto kernel module
   memory, then write shellcode there. The payload now resides in *kernel
   space*.

4. **Execute via a legitimate kernel entry point.** Trigger the vulnerable
   driver path (`/dev/vuln`) so control flows into the kernel-resident
   shellcode. Because the instruction and data fetches target supervisor pages,
   SMAP (and `CR4.SMAP` pinning) never intervenes.

!!! warning
    A related class of bypass is *state confusion* rather than data relocation:
    if an exception/fault handler returns from a `copy_*` routine **without
    clearing `RFLAGS.AC`**, the rest of the syscall runs with SMAP effectively
    off. Such handler bugs have appeared in real kernels (e.g. a FreeBSD
    `copy_fault` path that left `%RFLAGS.AC` set after `copyin()`/`copyout()`).

## Detection

- Audit for kernel code paths that re-enter user copy routines on a fault and
  confirm `CLAC` always executes on every exit (no `AC` leak across the
  handler).
- Monitor for unexpected page-table writes from process context and for
  user VAs being remapped onto kernel physical frames.

## Mitigation

- Combine SMAP with [exclusive-page-frame-ownership](exclusive-page-frame-ownership.md)
  (XPFO), which unmaps user frames from the physmap direct alias and directly
  defeats `ret2dir`-style kernel-resident payloads.
- Keep `CR4.SMAP` pinned (prevents ROP'ing the bit off) and enforce
  [strict-kernel-rwx](strict-kernel-rwx.md) so writable kernel staging areas
  are not also executable.
- Harden allocators ([hardened-usercopy](hardened-usercopy.md)) and randomize
  layout so locating page tables / staging areas is harder.

## References

- [SMAP — ir0nstone binary exploitation notes](https://ir0nstone.gitbook.io/notes/binexp/kernel/smap)
- [Bypassing SMAP via physmap spray and page-table manipulation (kernel-exploit-practice)](https://github.com/pr0cf5/kernel-exploit-practice/blob/master/bypass-smap/README.md)
- [ret2dir: Deconstructing Kernel Isolation (Kemerlis et al., Black Hat EU 2014)](https://blackhat.com/docs/eu-14/materials/eu-14-Kemerlis-Ret2dir-Deconstructing-Kernel-Isolation.pdf)
