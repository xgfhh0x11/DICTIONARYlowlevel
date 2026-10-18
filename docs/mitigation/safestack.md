# SafeStack

> LLVM `-fsanitize=safe-stack` (from Code-Pointer Integrity, Kuznetsov et al. OSDI'14) splits each thread's stack into a *safe stack* holding return addresses and a separate *unsafe stack* holding overflowable buffers, so a stack buffer overflow can never reach a return address.

## Mechanism

!!! note "Why it works"
    A classic stack buffer overflow works because the vulnerable buffer and the
    saved return address live in the **same contiguous stack frame**: writing
    past the end of a local `char buf[N]` walks upward into the saved return
    address. SafeStack breaks that adjacency.

    The compiler performs an escape/safety analysis on every function's locals
    and partitions them:

    - The **safe stack** holds objects "that are always accessed in a safe way"
      — the return address, register spills, and locals whose access pattern the
      compiler can prove is in-bounds.
    - The **unsafe stack** holds "everything else," chiefly arrays and any local
      whose address escapes or is indexed in a way the compiler cannot bound.

    Because the only objects an attacker can overflow now live on the *unsafe*
    stack, and return addresses live on the *physically separate* safe stack, an
    overflow of an unsafe buffer "cannot corrupt the safe stack contents." The
    invariant is **spatial separation of control data from attacker-writable
    data** — the same idea as a [shadow stack](shadowcallstack.md), but achieved
    by splitting which objects go where rather than by duplicating the return
    address. The safe stack's location is randomized and *hidden*: its integrity
    rests on the attacker not knowing (or being able to corrupt a pointer to)
    its address.

    SafeStack is the cheap backward-edge half of the broader
    [Code-Pointer Integrity](code-pointer-integrity.md) design; full CPI/CPS adds
    forward-edge (indirect call/vtable) protection.

## Walkthrough

**1. Compile with the flag.** It must be passed to *both* compile and link:

```text
$ clang -fsanitize=safe-stack -O2 vuln.c -o vuln
```

**2. The two-stack model at runtime.** The conventional `%rsp` continues to point
at the safe stack. The unsafe stack pointer is kept in a thread-local variable
and consulted only for functions that actually need an unsafe frame:

```text
__safestack_unsafe_stack_ptr      ; thread-local unsafe stack top
```

Most small leaf functions have no unsafe locals, so they never touch the unsafe
stack — which is why measured overhead is "less than 0.1% on average."

**3. Query the unsafe stack from your program** via the documented interface:

```c
#include <sanitizer/safestack_interface.h>

void *p   = __safestack_get_unsafe_stack_ptr();
void *bot = __safestack_get_unsafe_stack_bottom();
void *top = __safestack_get_unsafe_stack_top();
```

??? example "Effect on a textbook overflow"
    Given `void f(){ char buf[64]; gets(buf); }`, `buf` is placed on the unsafe
    stack while `f`'s return address stays on the safe stack. Overflowing `buf`
    smashes adjacent *unsafe-stack* data but the `ret` still reads an
    uncorrupted saved address — defeating the naive
    stack buffer overflow ⇒
    ret2libc chain that relies on overwriting the
    return address in place.

## Detection

SafeStack is a build-time property, not a runtime alarm: it does not log or
report on a thwarted overflow (it simply makes the overwrite land on harmless
memory). Confirm a binary was built with it by checking that it links the
SafeStack runtime / references `__safestack_unsafe_stack_ptr`, e.g. with `nm` or
`readelf -s`.

## Mitigation

*(Residual risk / bypass.)* SafeStack protects **only** return addresses and
register spills, and only by **information hiding**:

- It does nothing against **indirect-call / function-pointer hijacking**: "an
  attacker can overwrite a function pointer on the heap or the unsafe stack and
  cause a program to call an arbitrary location." Pair it with CPI/CPS or
  [Clang CFI](clang-cfi.md) for forward edges.
- The safe stack pointer can **leak**, collapsing the hiding guarantee — via
  `swapcontext`, exception unwinding, `__builtin_frame_address`, or runtime
  bugs. Once disclosed, the safe stack is directly writable like any other
  region, so SafeStack is weaker than a hardware-enforced
  [shadow stack](intel-cet-shadow-stack.md) that verifies on every `ret`.
- Compatibility carve-outs widen the attack surface: GC must scan both stacks,
  `sigaltstack()` signal handlers need
  `__attribute__((no_sanitize("safe-stack")))`, and `ucontext.h` is unsupported.

## References

- Clang documentation. *SafeStack.* — <https://clang.llvm.org/docs/SafeStack.html>
- Kuznetsov, Szekeres, Payer, Candea, Sekar, Song. *Code-Pointer Integrity*,
  OSDI'14. — <https://www.usenix.org/conference/osdi14/technical-sessions/presentation/kuznetsov>
