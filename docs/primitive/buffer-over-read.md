# Buffer over-read

> Read past the end of a buffer, leaking adjacent memory (CWE-125 / CWE-126) — the Heartbleed class.

## Mechanism

!!! note
    CWE-125 (Out-of-bounds Read): *"The product reads data past the end, or
    before the beginning, of the intended buffer."* CWE-126 (Buffer Over-read)
    is the **child** specific to reading *after* a buffer: *"The product reads
    from a buffer using access mechanisms such as indexes or pointers that
    reference memory locations after the targeted buffer."* It occurs *"when
    the pointer or its index is incremented to a position past the end of the
    buffer."*

The invariant: C/C++ perform no runtime bounds checking. When an
attacker-supplied length or index exceeds the real buffer size, the read
silently continues into adjacent heap/stack memory — which may hold keys or
pointers. No crash is required, and a leaked pointer defeats ASLR, upgrading a
disclosure into reliable exploitation.

!!! warning
    The canonical case (MITRE's own Observed Example) is **Heartbleed
    (CVE-2014-0160)**: an inconsistent length parameter (CWE-130) drives an
    out-of-bounds read returning memory that *"could include private
    cryptographic keys and other sensitive data."*

## Walkthrough

Attacker-controlled length, no bound check (Heartbleed-style):

```c
char buf[64];
int  msgLength;                 // attacker-controlled
char *dst = malloc(msgLength);
memcpy(dst, buf, msgLength);    // no check that msgLength <= sizeof(buf)
// dst returned to attacker
```

Expected behavior: if `msgLength > 64`, `memcpy` reads past `buf`, copying
adjacent process memory (keys, libc/heap pointers) into `dst`, which is sent
back to the attacker. The over-read succeeds silently — turning a length bug
into an [address leak](address-leak.md) /
[memory disclosure](information-leak-memory-disclosure.md).

## Detection

- AddressSanitizer flags heap/stack/global over-reads with redzones.
- Valgrind memcheck reports reads of uninitialized/out-of-bounds memory.
- Fuzzing with sanitizers surfaces length-driven over-reads.

## Mitigation

- Validate that the requested length ≤ the actual buffer size before copying.
- Use length-bounded APIs and container types that carry their own size.
- Compiler `_FORTIFY_SOURCE` catches some constant-size over-reads.

## References

- [CWE-125: Out-of-bounds Read (MITRE)](https://cwe.mitre.org/data/definitions/125.html)
- [CWE-126: Buffer Over-read (MITRE)](https://cwe.mitre.org/data/definitions/126.html)
