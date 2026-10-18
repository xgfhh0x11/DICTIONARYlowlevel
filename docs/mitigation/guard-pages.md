# Guard pages

> Unmapped / `PROT_NONE` pages placed next to stacks and allocations so a linear overflow faults instead of silently corrupting the neighboring mapping.

## Mechanism

A guard page is a page-sized hole with no read/write/execute permission placed
adjacent to a region that can grow or overflow. Because the page is
un-addressable, the *first* sequential access past the end of the protected
region takes a fault (SIGSEGV in userspace, an oops/panic in the kernel) instead
of landing on the neighboring mapping.

The canonical kernel use is the **stack guard gap**. The original stack guard
page (added for CVE-2010-2240) put a single 4 KiB trap between the stack VMA and
its neighbor. **Stack Clash (CVE-2017-1000364)** showed one page is too small:
by allocating large stack frames a program could *jump over* the 4 KiB gap so
that an access into the stack actually landed in the adjacent mapping (typically
the heap), giving controlled corruption and privilege escalation without ever
touching the guard page.

!!! note "Invariant a guard page enforces"
    The fix (commit `1be7107fbe18`, "mm: larger stack guard gap, between vmas")
    maintains the gap as **empty space between VMAs** rather than inside the
    stack VMA — it uses `vm_start_gap()` in place of `vm_start` (and
    `vm_end_gap()` for `VM_GROWSUP`) in the few places that must respect it,
    chiefly `arch_get_unmapped_area()` and the VMA tree's subtree-gap support.
    The gap defaults to **256 pages (~1 MiB on 4 KiB-page systems)** and is
    tunable with the `stack_guard_gap=` boot parameter (in page units).

    Invariant: *the stack can never grow to within `stack_guard_gap` pages of
    another mapping*, so a frame larger than the gap is required to reach a
    neighbor — and a single linear walk faults long before it can.

Related guard regions enforce the same "fault before you reach the neighbor"
property elsewhere: glibc surrounds each thread stack with a guard region
(`pthread_attr_setguardsize`), and the kernel's `VMAP_STACK` allocates each
thread's kernel stack in vmalloc space with unmapped **guard pages** on either
side so a kernel-stack overflow faults instead of clobbering adjacent kernel
memory.

## Walkthrough

**1. Read the current stack guard gap.** A larger-than-default gap is visible as
a hole between the stack and the mapping below it:

```text
$ cat /proc/self/maps | tail -3
7ffd1c2a1000-7ffd1c2c2000 rw-p 00000000 00:00 0   [stack]
7ffd1c3f0000-7ffd1c3f4000 r--p 00000000 00:00 0   [vvar]
...
```

The unmapped span immediately below `[stack]` is the guard gap; the stack
allocator refuses to place another VMA within `stack_guard_gap` pages of it.

**2. Trigger the guard with a deliberate jump.** A frame larger than the gap is
needed to skip it — without that, the very first probe into the gap faults:

```c
/* touch memory one page below the current stack pointer */
volatile char *p = (char *)&p - 4096;
*p = 0;     /* lands in the guard gap -> SIGSEGV */
```

```text
$ ./probe
Segmentation fault (core dumped)
```

??? example "Inspecting a thread stack guard with glibc"
    ```c
    pthread_attr_t a; size_t g;
    pthread_attr_init(&a);
    pthread_attr_getguardsize(&a, &g);
    /* g is the per-thread guard region size, default one page */
    ```

!!! warning "A guard page only stops *linear* overruns"
    A single un-addressable page stops a sequential walk, but an overflow that
    *skips* past it (Stack Clash) or an arbitrary write with attacker-controlled
    offset can land beyond the guard. This is exactly why the gap was widened
    from 4 KiB to ~1 MiB rather than left at one page.

## Mitigation

Guard pages are themselves a mitigation; they compose with
[init-on-alloc](init-on-alloc.md) / [init-on-free](init-on-free.md) and slab
hardening for heap objects, and with `VMAP_STACK` for kernel stacks. Keep
`stack_guard_gap` at its default (or larger) and prefer kernels built with
`CONFIG_VMAP_STACK`.

## References

- torvalds/linux. *mm: larger stack guard gap, between vmas* (commit
  `1be7107fbe18`). —
  <https://github.com/torvalds/linux/commit/1be7107fbe18eed3e319a6c3e83c78254b693acb>
- Red Hat. *Stack Guard Page Circumvention (CVE-2017-1000364 / Stack Clash).* —
  <https://access.redhat.com/security/vulnerabilities/stackguard>
