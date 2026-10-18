# SPARC Application Data Integrity

> Hardware memory-versioning on SPARC M7+ that tags each 64-byte block and the pointers used to reach it, raising a trap when a load/store's pointer version mismatches the target memory's version.

## Mechanism

!!! note
    Conceptual: WHY it works, the invariant/theory.

    Application Data Integrity (ADI), also marketed as Silicon Secured Memory,
    is implemented on the SPARC M7, M8, S7, T7, and T8 processors. It attaches a
    small **version number** to two things at once: to physical memory (per
    64-byte ADI block — the same size as a cacheline) and to the **top bits of
    the virtual address** used to reach that memory. On every load and store the
    MMU compares the version encoded in the pointer against the version stored
    for the target block; on a mismatch it raises an exception.

    The invariant is "you may only dereference memory through a pointer carrying
    the *correct* color." This directly catches two bug classes that underlie
    most memory-corruption exploits:

    - **Linear buffer overflows**: adjacent allocations are colored with
      different versions, so a write that runs off the end of one buffer into
      the next is dereferenced with the wrong version and traps.
    - **Stray / dangling pointer dereference (use-after-free)**: when memory is
      freed and recolored, a stale pointer still carries the old version and
      traps on use.

    On the SPARC M7 the version tag occupies **bits 63-60** of the virtual
    address (4 bits → 16 values). Two values are reserved: `0x0` and `0xf`
    **match any** target version and therefore never generate a mismatch —
    useful for a "wildcard" pointer that may legitimately touch any-colored
    memory. A task must explicitly opt in: the kernel sets `PSTATE.mcde` (MCD
    enable) for the task and `TTE.mcd` on the relevant TLB entries before
    versioning takes effect.

    Two trap flavors exist. A **precise** exception (`MCDPERR=1`) fires
    synchronously and delivers `SIGSEGV` with `si_code = SEGV_ADIPERR`; a
    **disrupting** exception is asynchronous (it may surface slightly after the
    offending access) and delivers `SIGSEGV` with `si_code = SEGV_ADIDERR`.

## Walkthrough

The Linux kernel exposes ADL parameters through auxiliary vectors, so a program
can discover the granule and tag width at runtime rather than hardcoding them:

```c
#include <sys/auxv.h>
#include <stdio.h>

int main(void) {
    unsigned long blksz = getauxval(AT_ADI_BLKSZ);  /* ADI block size, bytes */
    unsigned long nbits = getauxval(AT_ADI_NBITS);  /* number of version bits */
    printf("ADI block size = %lu bytes, version bits = %lu\n", blksz, nbits);
    return 0;
}
```

Expected on an ADI-capable M7-class machine:

```text
ADI block size = 64 bytes, version bits = 4
```

Enabling and tagging a region (Linux model):

1. Mark the mapping ADI-capable with `mprotect(addr, len, PROT_READ | PROT_WRITE | PROT_ADI)`.
   The kernel sets `PSTATE.mcde` for the task and `TTE.mcd` on the TLB entries.
2. Stamp each 64-byte block with a chosen version using the `stxa` store with
   ASI `ASI_MCD_PRIMARY` (or `ASI_MCD_ST_BLKINIT_PRIMARY`), iterating over every
   ADI block in the range.
3. Access the memory through a virtual address whose bits 63-60 encode that same
   version (e.g. version `0xa` → addresses with `0xa` in the top nibble).

On Solaris the equivalent controls are library/syscall based: `memcntl(2)` /
`mmap(2)` enable ADI on pages, `meminfo(2)` queries ADI status, `pmap(1)`
reports which mappings have ADI on, and `libadimalloc` is an ADI-aware
allocator that colors each `malloc()` chunk automatically. Data-transfer
syscalls (`read()`, `write()`, `copyin()`/`copyout()`, `uiomove()`, …) also
honor versions and return errors on mismatch.

!!! warning
    The wildcard versions `0x0` and `0xf` defeat protection if a sensitive
    pointer is left at a wildcard color, and the 4-bit tag means only 14
    distinguishable non-wildcard colors — adjacent allocations can collide on a
    version by chance, so ADI is probabilistic for spatial safety, not a hard
    bounds check.

## Detection

A version mismatch surfaces to the process as `SIGSEGV` with
`si_code == SEGV_ADIPERR` (precise) or `SEGV_ADIDERR` (disrupting); a fault
handler or fuzzer harness can inspect `siginfo` to attribute the crash to ADI
rather than an ordinary page fault.

## References

- [Application Data Integrity (ADI) — The Linux Kernel documentation](https://docs.kernel.org/arch/sparc/adi.html)
- [Introduction to SPARC M7 and Application Data Integrity (ADI) — Oracle](https://swisdev.oracle.com/_files/What-Is-ADI.html)
- [Using Application Data Integrity (ADI) — Oracle Solaris 11.3 Programming Interfaces Guide](https://docs.oracle.com/cd/E53394_01/html/E54815/gqajs.html)
