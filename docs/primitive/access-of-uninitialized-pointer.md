# Access of uninitialized pointer

> Dereference a pointer before it is assigned a valid value, so its stale stack/heap contents become the target address (CWE-824).

## Mechanism

!!! note
    CWE-824: *"The product accesses or uses a pointer that has not been
    initialized."* An uninitialized pointer holds whatever residual bytes
    occupy its stack slot or heap region. When the program reads, writes, or
    calls through it, the *garbage value* — not a valid object — selects the
    target. MITRE notes that depending on memory layout and allocator
    behavior, *"the attacker might be able to influence the contents of the
    uninitialized pointer."*

The invariant: the pointer's value is undefined, but undefined ≠ random in
practice. A prior function's locals/arguments, a freed chunk's metadata, or a
heap-sprayed value can deterministically occupy that slot, turning "undefined"
into "attacker-chosen." MITRE's official consequences:

- **Read memory** — used in a read, leaks sensitive memory.
- **DoS** — points at unmapped/NULL memory, crash.
- **Execute unauthorized code** — used in a call, or written through with an
  attacker-controlled target.

## Walkthrough

A write through an uninitialized pointer whose slot the attacker primed:

```c
void priming(void) {
    char *q = (char *)0x404060;   // attacker value lands in this stack slot
}
void vuln(void) {
    char *p;                       // never initialized -> reuses q's bytes
    /* ... */
    strcpy(p, attacker_data);      // write to 0x404060 (attacker-chosen)
}
int main(void) { priming(); vuln(); }   // same frame depth -> slot reuse
```

Expected behavior: because `vuln`'s frame reuses the stack region `priming`
just left, `p` inherits `0x404060`, so `strcpy` writes attacker data to a
chosen address — an [arbitrary write](arbitrary-write-primitive.md). If `p`
holds a bad/NULL value instead, the process crashes.

??? example "Stale heap pointer variant"
    A freed-then-reallocated struct whose pointer field is not re-initialized
    keeps the *previous* owner's pointer. Calling through it is a flavor of
    [use-after-free](use-after-free.md) / dangling-pointer dereference.

## Detection

- Compilers: `-Wuninitialized` / `-Wmaybe-uninitialized`, `clang
  -Wsometimes-uninitialized`.
- Runtime: MemorySanitizer (MSan) reports uses of uninitialized values;
  Valgrind memcheck flags conditional jumps/derefs on undefined data.

## Mitigation

- Always initialize pointers (`= NULL`) at declaration and gate every
  dereference on non-NULL.
- Zero freed structures' pointer fields; use `calloc` where appropriate.
- Static analysis and MSan in CI catch most instances.

## References

- [CWE-824: Access of Uninitialized Pointer (MITRE)](https://cwe.mitre.org/data/definitions/824.html)
