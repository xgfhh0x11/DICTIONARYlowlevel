# Intel Memory Protection Extensions (historical)

> Deprecated Skylake-era hardware bounds checking: four `BND0`-`BND3` registers plus `bndcl`/`bndcu` checks inserted around pointer dereferences, removed from GCC 9, the Linux kernel (5.6), and glibc (2.35) after poor performance and adoption.

## Mechanism

!!! note "Why it works"
    MPX attacked spatial memory safety — out-of-bounds reads and writes — by
    associating **explicit lower/upper bounds with each pointer** and checking every
    dereference against them in hardware, so a buffer overflow faults instead of
    corrupting adjacent memory.

    - Four 128-bit **bounds registers `BND0`-`BND3`** each hold a pair of 64-bit
      values: a lower bound (LB) and an upper bound (UB) of the object the pointer
      should stay within.
    - The compiler instruments code so that **before each load or store through a
      pointer** it emits a bounds check: **`bndcl`** (check lower bound) and
      **`bndcu`**/**`bndcn`** (check upper bound) compare the pointer in a GPR
      against the bounds in a `BND` register; a violation raises a #BR
      bound-range-exceeded exception. **`bndmk`** creates new bounds, **`bndmov`**
      moves bounds register-to-register or to memory.
    - Because there are only four BND registers but unboundedly many live pointers,
      bounds spill to memory through a **two-level Bounds Directory / Bounds Table**
      structure addressed by the pointer's own location: **`bndstx`** stores a
      pointer's bounds into the table and **`bndldx`** loads them back, so bounds
      "follow" a pointer through memory.
    - Configuration and status sit in dedicated registers: `BNDCFGU` (user-mode
      config) / `IA32_BNDCFGS` (supervisor) enable the feature and hold the bound
      directory base, and `BNDSTATUS` records the cause of a #BR fault. The legacy
      prefix encoding means BND instructions decode as NOPs on CPUs without MPX, so
      one binary can run on both.

    Invariant: *every instrumented dereference is checked against bounds that travel
    with the pointer.* In practice that invariant was expensive and incomplete —
    which is why MPX is now history.

## Walkthrough

**1. Build with MPX instrumentation (on a toolchain old enough to support it).**
GCC < 9 and ICC accepted `-fcheck-pointer-bounds -mmpx`:

```text
$ gcc -fcheck-pointer-bounds -mmpx -o demo demo.c    # GCC <= 8 only
```

**2. Inspect the emitted checks.** Around a pointer store the compiler brackets the
access with bounds instructions:

```text
bndmk   (%rdi,%rsi,1), %bnd0      ; make bounds [rdi .. rdi+rsi] for buffer
bndcl   (%rax), %bnd0             ; check rax >= lower bound
bndcu   7(%rax), %bnd0            ; check rax+7 <= upper bound  (#BR on violation)
mov     %rcx, (%rax)              ; the now-checked store
```

**3. Bounds that outlive the registers spill via the table:**

```text
bndstx  %bnd0, (%rbx,%rax,1)      ; store bounds for pointer at [rbx+rax]
; ... later ...
bndldx  (%rbx,%rax,1), %bnd0      ; reload them before dereference
```

**4. Confirm it is gone on a modern stack.** Current compilers reject the flags —
the feature was removed:

```text
$ gcc -fcheck-pointer-bounds -mmpx -c demo.c
cc1: error: '-fcheck-pointer-bounds' is not supported with MPX disabled/removed
```

!!! warning "Why MPX was abandoned"
    MPX measured poorly and covered little: studies reported up to ~4x worst-case
    slowdown (~50% average), it protected only **spatial** safety (no use-after-free
    / temporal protection), it had thread-safety hazards in the bounds-table updates,
    and it conflicted with other extensions. Removal followed quickly: **GCC 9.1**
    dropped it, the **Linux kernel removed MPX in 5.6**, **glibc 2.35** removed its
    MPX support, and Intel deprecated MPX, leaving it absent from later CPUs.
    Software bounds checkers (AddressSanitizer) and ARM MTE / pointer schemes filled
    the niche instead.

## References

- Wikipedia. *Intel MPX.* — <https://en.wikipedia.org/wiki/Intel_MPX>
- Oleksii Oleksenko et al. *Intel MPX Explained.* (arXiv) —
  <https://arxiv.org/pdf/1702.00719>
- Phoronix. *Glibc 2.35 Removes The Long-Deprecated Intel MPX Support.* —
  <https://www.phoronix.com/news/Glibc-2.35-Removes-Intel-MPX>
