# Supervisor Mode Access Prevention

> Intel CPU feature (CR4.SMAP, bit 21) that faults when ring-0 *reads or writes* a user-accessible page, unless the kernel opts in via EFLAGS.AC (STAC/CLAC).

## Mechanism

!!! note "Why it works"
    When `CR4.SMAP = 1`, supervisor-mode *data* accesses are not allowed to
    linear addresses that are accessible in user mode (U=1 page-table entry).
    A stray kernel dereference of a user pointer — the textbook NULL-pointer and
    "kernel fooled into reading user memory" bug class — faults instead of
    silently following an attacker-controlled value. The kernel re-enables
    access only around explicit, audited copies by setting `EFLAGS.AC = 1`
    (when `CPL < 3`); Intel added the single-cycle `STAC` (set AC) and `CLAC`
    (clear AC) instructions for this. Crucially, *implicit* supervisor accesses
    (descriptor-table loads, etc.) to user pages fault regardless of AC.

SMAP turns "kernel accidentally trusts a user-controlled pointer" into a fault.
That is exactly what classic ret2usr-style data payloads
(fake structures placed in userland) rely on, so SMAP forces attackers to keep
their payload inside kernel-accessible memory.

## Walkthrough

Check for the feature on Linux:

```bash
grep -o '\bsmap\b' /proc/cpuinfo | head -1
# smap        (present => CPU supports SMAP; introduced with Intel Broadwell)
```

Linux wraps every legitimate user access with the AC dance. The user-access
helpers (`copy_to_user()`, `copy_from_user()`, `get_user()`, `put_user()`) are
bracketed by `STAC`/`CLAC`:

```text
stac                 ; EFLAGS.AC = 1  -> SMAP temporarily off for this access
... rep movsb ...    ; the audited copy to/from the user page
clac                 ; EFLAGS.AC = 0  -> SMAP back on
```

??? example "Kernel patch series (H. Peter Anvin)"
    The mainline enablement (with Ingo Molnar, Thomas Gleixner) added:

    - `x86, smap: Add CR4 bit for SMAP`
    - `x86, smap: Add STAC and CLAC instructions to control user space access`
    - wrapping of `copy_user_64.S`, `getuser.S`, `putuser.S`, `uaccess.h`

    > "When SMAP is active, the kernel cannot normally access pages that are
    > user space (U=1)." … "the kernel can access user space pages if
    > EFLAGS.AC=1."

!!! warning "AC must be balanced"
    Any kernel path that leaves `AC=1` (an unbalanced `STAC` with no `CLAC`, or
    a gadget that flips AC) reopens the whole address space to ring-0 data
    accesses — see residual risks below.

## Detection

A missing or stray user dereference now produces a page fault with the SMAP
violation visible in the oops (the faulting address is a user address accessed
from ring 0 with `AC=0`). During development this surfaces latent bugs "before
the bad code is shipped in a mainline kernel."

## Mitigation

SMAP is a *defense*; its residual risk surface:

- **Kernel-resident payload** — place the fake structs/shellcode in
  kernel-accessible memory so no user page is touched. See
  SMAP bypass via kernel-resident payload
  and ret2dir-style direct-map reuse.
- **AC-flag manipulation** — ROP a `stac`/`popf` gadget (or otherwise set
  `EFLAGS.AC=1`) to disable SMAP for the duration of the exploit.
- **Clearing the CR4 bit** — see
  Disable SMEP/SMAP via CR4 ROP; modern CR4
  pinning makes this a no-op.

Pairs with [SMEP](supervisor-mode-execution-prevention.md) (execution) and is
complemented by PaX's earlier [UDEREF](pax-uderef.md).

## References

- [x86: Supervisor Mode Access Prevention (LWN)](https://lwn.net/Articles/517251/)
- [Supervisor mode access prevention (LWN)](https://lwn.net/Articles/517475/)
