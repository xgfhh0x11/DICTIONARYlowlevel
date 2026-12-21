# Type confusion

> A resource allocated/initialized as one type is later accessed as an incompatible type, so the code reads or writes fields that do not exist at the interpreted offsets.

## Mechanism

CWE-843 defines type confusion as allocating or initializing a resource (a pointer,
object, or variable) using one type, then later accessing that resource using an
*incompatible* type. The bytes in memory never change interpretation by themselves —
the program does. Because the new type expects a different field layout, vtable
pointer, or size than the bytes actually represent, dereferencing a field reads or
writes memory the attacker chose, or a pointer that was really an integer (and vice
versa).

!!! note
    The invariant being violated is "a typed access matches the object's true
    runtime type." A union that overlays a `char *str` and an `int id` in the same
    storage is the textbook case: writing the integer field silently rewrites the
    pointer bits, so a later read of `str` dereferences attacker-controlled bytes
    (CWE-843's own demonstrative example). In C++ this happens with an unchecked
    `static_cast`/`reinterpret_cast` down to a sibling type, or by reusing freed
    storage (UAF) as a different object so the *old* vtable pointer is interpreted as
    a *new* one. In JIT engines like V8, TurboFan speculates an object's `Map`
    (hidden class); if a bug lets the real Map diverge from the speculated one, the
    compiled code accesses the object at the wrong field offsets — a powerful,
    primitive-free read/write. This is why type confusion is so often the first link
    in a `vtable-hijacking` or `fake-vtable` chain.

## Walkthrough

A minimal C++ illustration of an unsafe downcast confusing two unrelated layouts:

```cpp
struct Base { virtual void f(); };
struct A : Base { long data; };          // {vptr, data}
struct B : Base { void (*cb)(); };        // {vptr, cb}  -- function pointer field

Base *p = new A();                        // really an A
B   *b = static_cast<B*>(p);              // UNCHECKED: now treated as a B
b->cb = (void(*)())0xdeadbeef;            // writes A::data offset as a code pointer
b->cb();                                  // calls attacker-controlled "callback"
```

The bytes at the second word were `A::data` (plain integer storage); read back through
`B`, they are interpreted as a function pointer and invoked.

The union form from CWE-843, where one write corrupts a pointer:

```c
union { char *str; int id; } u;
u.str = name;       // store a pointer
u.id  = 0x41414141; // overwrite low bits as an "int"
puts(u.str);        // dereference of a now-corrupt pointer  -> OOB / crash
```

!!! warning
    Type confusion frequently rides on top of a use-after-free: free an object of
    type A, reallocate the same slot as type B, then keep using the dangling A
    pointer. The "two types" never coexist in source — the allocator hands the same
    bytes to both. Treat any UAF where the reused object differs in shape as a type
    confusion in disguise.

??? example "Real-world class: V8 TurboFan Map confusion"
    In browser exploitation the JIT compiler speculates an object's hidden class
    (`Map`). A modelling bug (e.g. CVE-2020-16009, CVE-2021-30551) lets the real Map
    deprecate/diverge from the one the compiled code assumed, so the generated code
    reads/writes the object at offsets belonging to a different shape — yielding an
    out-of-bounds read/write primitive directly, with no memory-corruption bug
    needed first.

## Detection

- Compile C++ with `-fsanitize=vptr` (part of UBSan); CFI (`-fsanitize=cfi-derived-cast`,
  `-fsanitize=cfi-unrelated-cast`) flags bad downcasts at the call site.
- Prefer `dynamic_cast` where RTTI is available; a failed cast yields `nullptr`/throws
  instead of silently aliasing.
- Audit `union` discriminants, `reinterpret_cast`, and any UAF where the reused
  allocation has a different layout than the original.

## Mitigation

- Tag and check object types before access (discriminated unions, `dynamic_cast`,
  runtime type IDs); never cast across sibling types without verification.
- Memory-safe languages (Rust, managed runtimes) eliminate the C/C++ OOB consequence,
  though logic-level confusion can still cause incorrect behaviour.
- In JIT engines, install code dependencies so speculated-type assumptions deoptimize
  when the underlying Map changes.

## References

- [CWE-843: Access of Resource Using Incompatible Type ('Type Confusion')](https://cwe.mitre.org/data/definitions/843.html)
- [Project Zero / 0-days In-the-Wild: CVE-2020-16009 Chrome TurboFan type confusion](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2020/CVE-2020-16009.html)
- [Project Zero / 0-days In-the-Wild: CVE-2021-30551 Chrome V8 type confusion](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-30551.html)
