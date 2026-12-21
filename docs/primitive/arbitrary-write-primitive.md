# Arbitrary write primitive (write-what-where)

> Control both the value written and the destination address — the universal corruption primitive (CWE-123).

## Mechanism

!!! note
    CWE-123 *Write-what-where Condition*: *"Any condition where the attacker
    has the ability to write an arbitrary value to an arbitrary location, often
    as the result of a buffer overflow."* Once any N-byte store is fully
    attacker-controlled, you can overwrite a pointer the program later
    **dereferences for control flow**. It works because code-pointer integrity
    is not enforced at the store site — MITRE notes the attacker *"can redirect
    a function pointer to their own malicious code."*

The invariant: a single controlled store is the lowest-common-denominator
primitive. Everything downstream (RIP control, privilege escalation) is a
choice of *target*. MITRE's consequences span Integrity/Confidentiality/
Availability: *Modify Memory; Execute Unauthorized Code; Gain Privileges; DoS;
Bypass Protection Mechanism.*

**Typical targets:** GOT entries (without Full RELRO),
[`__free_hook`/`__malloc_hook`](free-hook-overwrite.md) (glibc ≤ 2.33), the
saved **return address**, vtables, and application function pointers.

## Walkthrough

A format-string `%n` is a classic write-what-where (`%n` writes the count of
bytes printed so far to the pointer argument):

```c
printf(user_input);     // attacker controls the format string
```

```python
from pwn import *
# write value V to address A, split into byte-sized %hhn writes
target = elf.got['exit']
writes = {target: (libc.sym['system'] & 0xff),
          target+1: ((libc.sym['system'] >> 8) & 0xff), ...}
payload = fmtstr_payload(offset, {target: libc.sym['system']})
p.sendline(payload)
```

Expected behavior: the pointer at address `A` (e.g. `exit@GOT`) is overwritten
with `system`; the next call through it transfers control to the attacker's
target — arbitrary code execution. A stack overflow that clobbers a saved
return address is the equivalent stack-based write-what-where.

??? example "Heap-metadata write-what-where"
    Allocator attacks ([tcache poisoning](tcache-poisoning.md),
    [unsafe unlink](unsafe-unlink.md)) return a chunk at an
    attacker-chosen address; writing to that chunk *is* the write-what-where,
    reaching hooks, the GOT, or `__exit_funcs`.

## Detection

- ASan/Valgrind flag out-of-bounds and many invalid writes.
- Control-flow integrity / shadow stacks detect the *use* of a corrupted code
  pointer rather than the write itself.

## Mitigation

- **Full RELRO** removes the GOT as a target; glibc ≥ 2.34 removed the malloc
  hooks; pointer mangling protects exit handlers and TLS dtors.
- Stack canaries + NX + CFI raise the cost of converting the write to
  execution.
- Targets harden, but a true write-what-where remains powerful — defenses
  focus on eliminating the underlying bug.

## References

- [CWE-123: Write-what-where Condition (MITRE)](https://cwe.mitre.org/data/definitions/123.html)
