# ShadowCallStack

> A compiler-instrumented, separately-allocated stack that stores only return addresses, defeating return-address overwrites from buffer overflows.

## Mechanism

!!! note
    ShadowCallStack (SCS) is a compiler hardening mode in LLVM/Clang
    (`-fsanitize=shadow-call-stack`). The invariant it enforces is: **a
    function's return address is read back from a memory region that is
    distinct from, and not adjacent to, the data buffers that overflows
    typically corrupt.**

    A normal frame stores the saved return address on the same contiguous
    stack as local arrays. A linear overflow of a local buffer therefore
    reaches the return slot — the canonical stack-smash. SCS breaks that
    adjacency by maintaining a second stack that holds *only* one word per
    call frame: the return address. In the function prolog the return
    address is pushed onto the shadow stack; in the epilog it is read back
    from the shadow stack (not from the regular stack) before `ret`.

    The shadow stack is referenced through a dedicated, ABI-reserved
    register (`SCSReg`) so the pointer to it never lives in attacker-reachable
    stack memory:

    - AArch64: `x18`
    - RISC-V (software): `x3`
    - RISC-V (hardware, Zicfiss): `ssp` with `-fcf-protection=return`

    Because the shadow stack is allocated independently with its own
    randomized base address, and pointers to it are rare, a contiguous
    buffer overrun or a typical use-after-free is very unlikely to also
    overwrite the shadow copy of the return address. The value remains on
    the regular stack too, but only for unwinders — it is otherwise unused
    for control flow. Leaf functions are inherently safe because `call`/`ret`
    on these targets operate on a register (the link register), not the
    stack.

## Walkthrough

On AArch64 the instrumented prolog/epilog look like this. `x18` is the
shadow-stack pointer; the return address `x30` (LR) is spilled to it:

```asm
str     x30, [x18], #8          ; push LR onto shadow stack, post-increment
stp     x29, x30, [sp, #-16]!   ; normal prologue (saves x29/x30 to real stack)
mov     x29, sp
bl      bar
add     w0, w0, #1
ldp     x29, x30, [sp], #16     ; normal epilogue restore (ignored for control)
ldr     x30, [x18, #-8]!        ; pop LR from shadow stack, pre-decrement
ret                             ; returns to the *shadow* copy
```

Building a program with SCS requires the flag at both compile and link
time, plus reserving the register on AArch64:

```bash
clang -target aarch64-linux-android \
  -fsanitize=shadow-call-stack -ffixed-x18 \
  -O2 prog.c -o prog
```

On AArch64 you must pass `-ffixed-x18` unless the target ABI already
reserves `x18` (Android, Darwin, Fuchsia and Windows do reserve it).

You can detect the mode at compile time and opt individual functions out:

```c
#if defined(__has_feature)
# if __has_feature(shadow_call_stack)
#  define HAS_SCS 1
# endif
#endif

/* exclude a function (e.g. one doing custom stack switching) */
__attribute__((no_sanitize("shadow-call-stack")))
void context_switch(void) { /* ... */ }
```

!!! warning
    SCS provides **no runtime of its own** in compiler-rt: "A runtime is
    not provided in compiler-rt so one must be provided by the compiled
    application or the operating system." On Android the runtime allocates
    the shadow stack and stores its guard-region address in TLS for
    thread teardown. If you enable `-fsanitize=shadow-call-stack` on a
    bare target without providing allocation/setup of `SCSReg`, the
    instrumented prolog will dereference an uninitialized register.

## Detection

A binary built with SCS can be recognized by the `str x30, [x18], #8` /
`ldr x30, [x18, #-8]!` idiom in non-leaf prologs/epilogs, and by `x18`
being reserved (never used as a scratch register). On systems with the
runtime, a separately mapped, randomized region with sparse pointers into
it is the shadow stack itself.

## Mitigation

Known limitations and weaknesses noted by the documentation:

- **Side channels / address guessing.** Protection depends on the shadow
  stack's address staying secret. It is vulnerable to "OS-level and
  processor side channels" and address-guessing attacks that locate the
  region.
- **`jmp_buf` leakage.** The shadow stack pointer can leak through
  structures such as `jmp_buf` used by `setjmp`/`longjmp`.
- **Data-only attacks.** SCS protects only the return address. It does not
  constrain indirect calls or corrupted data/function pointers, so it does
  not stop JOP, COOP, or data-only chaining — see
  block-oriented-programming and
  shadow-stack-aware-rop.
- **Register-pressure / ABI constraints.** Any code sharing a thread with
  SCS code must reserve `SCSReg`, limiting mixed-toolchain deployment.

It is complementary to forward-edge CFI (see
[clang-cfi](clang-cfi.md)) and to hardware shadow stacks
([intel-cet-shadow-stack](intel-cet-shadow-stack.md),
[arm-pacbti](arm-pacbti.md)).

## References

- [ShadowCallStack — Clang documentation](https://clang.llvm.org/docs/ShadowCallStack.html)
