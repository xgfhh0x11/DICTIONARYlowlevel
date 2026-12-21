# Function pointer overwrite

> Overwriting a stored code pointer (callback, vtable slot) so an indirect call jumps to attacker-chosen code.

## Mechanism

A function pointer — standalone, or a callback field inside a struct/object/vtable —
is a code address the program later invokes indirectly (`(*fp)(...)`). If a corruption
primitive (overflow, UAF, type confusion) lets the attacker write that slot, the
indirect call transfers control to an attacker-chosen address, hijacking control flow.

!!! note
    CWE-822 (Untrusted Pointer Dereference) covers the case where an untrusted value is
    converted to a pointer and dereferenced: "If the untrusted pointer is used in a
    function call, it is possible to gain control over the application's flow and execute
    arbitrary code." CWE-843 (Type Confusion) covers accessing a resource allocated as one
    type through an incompatible type, which in C/C++ commonly produces a corrupted pointer.

## Walkthrough

CWE-843's demonstrative example uses a union so an integer write aliases a pointer:

```c
struct MessageBuffer {
    int msgType;
    union {
        char *name;
        int nameID;
    };
};
```

Writing `buf.nameID` overwrites the storage shared with `buf.name`; an attacker who
controls `nameID` makes `buf.name` point to arbitrary memory. When that slot is later
treated as a function pointer and called, control flow lands at the attacker's address.
The same shape appears with a heap object whose first qword is a vtable/ops pointer: a
heap overflow or UAF reclaim swaps the pointer, and the next virtual call is hijacked
(see `vtable-hijacking`, `fake-vtable`).

!!! warning
    The attacker only needs the *write* to reach the pointer slot. Whether the corruption
    is a `heap-buffer-overflow`, `use-after-free`, or `arbitrary-write-primitive`, the
    final step — an indirect call through the clobbered pointer — is identical.

## Detection

AddressSanitizer flags the out-of-bounds or use-after-free write that corrupts the
pointer. CERT C rule EXP39-C catches the union/type-confusion pattern; SAST data/control
flow modeling is rated effective against CWE-822.

## Mitigation

Control-Flow Integrity (CFI) restricts indirect-call targets to valid signatures;
hardware indirect-branch tracking (CET/IBT) requires landing pads. Validate pointers from
untrusted input, avoid pointer-aliasing unions, and rely on ASLR/PIE to raise target cost.

## References

- [CWE-822: Untrusted Pointer Dereference](https://cwe.mitre.org/data/definitions/822.html)
- [CWE-843: Access of Resource Using Incompatible Type ('Type Confusion')](https://cwe.mitre.org/data/definitions/843.html)
