# Structures-Before-Canary Overwrite

> Achieve the exploit goal by overflowing into local variables, structs, or saved pointers that sit *before* the stack canary in memory — never touching or leaking the cookie itself.

## Mechanism

!!! note "Why it works"
    A stack canary (`__stack_chk_guard`) only protects the *saved return
    address and saved frame pointer*: the compiler places the cookie between
    local buffers and the saved RIP, and `__stack_chk_fail` aborts only if the
    cookie changes at function epilogue. It says nothing about the local
    variables, in-frame structures, and pointers that the compiler lays out
    *below* the canary (at lower addresses, written into first by a forward
    overflow). If the exploitation goal can be reached by corrupting one of
    those adjacent objects — an offset/index variable, a function pointer, a
    `FILE*`, a length field, a loop counter — the canary is never overwritten,
    `__stack_chk_fail` never fires, and the function returns normally.

The invariant a canary enforces is "the saved return address was not linearly
overwritten." An overflow that stays *before* the canary leaves that invariant
intact while still hijacking the program, so the defense is simply not in the
data path of the attack.

## Walkthrough

Classic target: an index/offset variable laid out adjacent to the overflowed
buffer. Overflowing it changes *where the next write lands*, letting the
attacker reach the return address directly while skipping the canary slot.

```c
char buf[16];
int  i;                 /* lives next to buf; controls the write offset */
for (i = 0; ; i++) {
    buf[i] = getchar();
    if (buf[i] == '\n') break;
}
```

> "While overflowing `buf` with your 17th character, it will end up overflowing
> into the local `i` variable. This variable will decide in the next iteration
> at what offset the rest of the data will be written" — letting the attacker
> skip the canary entirely and write directly to the return address.

??? example "Other adjacent objects that defeat the cookie"
    - **`scanf("%lf")` skip**: feeding a lone `.` leaves the target variable
      *not* overwritten, so a sequence of writes can step *over* the canary and
      land on the return pointer without corrupting the cookie.
    - **Adjacent function pointer / `longjmp` buffer / SEH record**: overwriting
      a callable pointer stored below the canary redirects control flow on the
      next indirect call, before the epilogue check ever runs.
    - **Length / size field of a following copy**: corrupting an in-frame struct
      member that bounds a later `memcpy` converts a small overflow into an
      arbitrary write that *itself* targets only the return address.

!!! warning "Layout is not guaranteed"
    Whether a useful object actually sits before the canary depends on compiler
    version, optimization level, and reordering. GCC/Clang move arrays *above*
    scalars precisely to reduce this exposure (see
    [Stack Protector / SSP](stack-canaries-stack-protector.md)), and
    [randstruct](randstruct-structure-layout-randomization.md) randomizes
    kernel struct layout. The attack only works when an exploitable object
    happens to be reachable before the cookie.

## Mitigation

This class is *not* stopped by the canary itself. What stops it:

- **Reorder locals so arrays sit above scalars** (SSP's
  `-fstack-protector-strong` layout, GCC `-fstack-reuse` behavior): keeps
  index/offset and pointer variables *above* the buffer so a forward overflow
  hits the canary before reaching them.
- **Bounds/overflow elimination** —
  [_FORTIFY_SOURCE](fortify-source.md) and
  [Stack Variable Auto-Init](stack-variable-auto-init.md) remove or constrain
  the overflow primitive.
- **Pointer-level integrity** —
  [Intel CET shadow stack](intel-cet-shadow-stack.md) protects the return
  address independently, and [Code-Pointer Integrity](code-pointer-integrity.md)
  protects in-frame code pointers, which a structures-before-canary write would
  otherwise corrupt.

Compare with the leak/brute classes —
[Stack Canary Leak](stack-canary-leak.md) and
[Byte-by-Byte Canary Brute Force](byte-by-byte-canary-brute-force.md) — which
instead defeat the *same* defense by recovering the cookie value.

## References

- [Stack Canaries — jorianwoltjer.com (Practical CTF)](https://book.jorianwoltjer.com/binary-exploitation/stack-canaries)
- [Stack Canaries — HackTricks](https://hacktricks.wiki/en/binary-exploitation/common-binary-protections-and-bypasses/stack-canaries/index.html)
