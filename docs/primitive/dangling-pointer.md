# Dangling pointer

> A pointer that still references memory which is no longer valid (freed or out of scope).

## Mechanism

A dangling pointer holds the address of memory that was previously valid but is no
longer — because the object was `free()`d or its lexical scope ended. The allocator
may since have reissued that memory to another object. Dereferencing the dangling
pointer therefore touches whatever now occupies the slot.

!!! note
    CWE-825 (Expired Pointer Dereference) is the *parent* of CWE-416
    (`use-after-free`) and CWE-415 (`double-free`). Reading through a dangling
    pointer leaks the new occupant; writing corrupts it — and if the new object
    holds a function pointer or vtable, that becomes arbitrary code execution.

## Walkthrough

The canonical bug: a pointer is freed (or goes out of scope) but later reused.

```c
char *ptr = malloc(SIZE);
if (err) {
    free(ptr);                       // ptr is now dangling
}
// ...
if (abrt) {
    log_error("operation aborted", ptr);   // expired pointer dereferenced
}
```

After `free(ptr)`, the chunk returns to the allocator's freelist. If attacker input
triggers a same-size allocation in between, that chunk is reissued and filled with
attacker bytes; the later dereference of `ptr` now reads/writes attacker-controlled
data. Expected behaviour ranges from a leak (read), to a crash/DoS, to control-flow
hijack when the reclaimed object is an ops/vtable struct — i.e. the classic
use-after-free chain.

## Detection

ASan / KASAN poison freed regions and report a use-after-free on the next access;
`valgrind --tool=memcheck` flags "Invalid read/write" on freed blocks. Static
analyzers track free-then-use dataflow.

## Mitigation

Set the pointer to `NULL` immediately after `free()` (turns a UAF into a
NULL-deref), null all aliases, or use RAII / a memory-safe language. Allocator
hardening (quarantine, delayed reuse, MTE) raises the bar but does not remove the
class.

## References

- [CWE-825: Expired Pointer Dereference](https://cwe.mitre.org/data/definitions/825.html)
