# Stack clash

> Growing a process's stack until it collides with an adjacent memory region, then "jumping" the guard page to overlap and corrupt that region.

## Mechanism

A process stack grows on demand: when the stack pointer touches unmapped memory,
the kernel's page-fault handler extends the stack downward. Qualys's 2017
advisory "The Stack Clash" showed this growth is not safely bounded against
neighbouring mappings.

!!! note
    The invariant that *should* hold is that the stack can only ever grow into
    free space, caught by a fault. The advisory breaks it: "if the stack-pointer
    of a process can move from the stack into another memory region (which ends
    exactly where the stack starts) without raising a page-fault, then the
    process uses this other memory region as if it were an extension of the
    stack." The kernel's defence is a **guard page** — an unmapped `PROT_NONE`
    page below the stack — but a large enough single allocation skips over it:
    "if the stack-pointer 'jumps' over the guard-page ... then no page-fault
    exception is raised and the stack extends into the other memory region."
    That theoretical guard-page jump was assigned **CVE-2017-1000364**. Once the
    stack and a neighbour (heap, `mmap`, or library) overlap the same pages,
    writes through one clobber the other.

The advisory frames exploitation as a sequence:

1. **Clash** — allocate stack memory until the stack abuts another region.
2. **Jump** — move the stack pointer over the guard page into that region
   without touching the guard page.
3. **Smash** — overwrite the stack with the other region, or vice-versa.

## Walkthrough

The clash is driven by anything that consumes large amounts of stack at once:
deep recursion, large `alloca()`/VLAs, or huge `argv`/`environ`. Qualys shipped
PoCs for several real bugs that supply the controlled allocation, including
**CVE-2017-1000366** (glibc `ld.so` interaction), **CVE-2017-1000367** (Sudo tty
parsing), and **CVE-2017-1000369** (Exim).

```c
/* conceptual: a single large alloca jumps the stack pointer past the guard page */
void deep(size_t n) {
    char gap[n];          /* attacker-influenced size = jump distance */
    gap[0] = 0;           /* first touch may land inside the heap/mmap region */
}
```

??? example "Observing the collision in /proc/<pid>/maps"
    ```text
    $ cat /proc/$(pidof victim)/maps
    ...
    7ffff7a00000-7ffff7dd0000 r-xp  ...  libc.so      <-- mmap region
    7ffffffde000-7ffffffff000 rw-p  ...  [stack]      <-- grows downward
    # under a stack-clash the [stack] low bound descends toward the mapping above;
    # a single oversized frame lets %rsp land inside the libc/mmap mapping,
    # so subsequent stack stores overwrite that region's data.
    ```
    The 4 KiB guard page that normally sits below `[stack]` is leapt over rather
    than touched, so no SIGSEGV is raised at the moment of the jump.

## Detection

Stack overflowing into a mapping shows up as anomalous `[stack]` bounds in
`/proc/<pid>/maps`, or as faults inside an unexpected region. Distros shipped
kernel patches that enlarge the guard region and (for some) add a stack-probing
ABI; mismatched probing is detectable at compile time.

## Mitigation

The coordinated fix enlarged the kernel stack guard gap (a 1 MiB guard region on
Linux) and added compiler **stack-probing** (`-fstack-clash-protection`) so each
large frame touches every guard page on the way down, guaranteeing a fault
instead of a jump. See [guard pages](../mitigation/guard-pages.md) and
[ASLR](../mitigation/address-space-layout-randomization.md) (the advisory also
defeated ASLR via offset2lib variants).

## References

- [Qualys Security Advisory — The Stack Clash (CVE-2017-1000364)](https://www.qualys.com/2017/06/19/stack-clash/stack-clash.txt)
- [Qualys blog — The Stack Clash](https://blog.qualys.com/vulnerabilities-threat-research/2017/06/19/the-stack-clash)
