# Buffer under-read

> Read from memory *before* the start of a buffer, via a negative index or underflowed pointer (CWE-127).

## Mechanism

!!! note
    CWE-127 (Buffer Under-read): *"The product reads from a buffer using buffer
    access mechanisms such as indexes or pointers that reference memory
    locations prior to the targeted buffer."* It happens *"when the pointer or
    its index is decremented to a position before the buffer, when pointer
    arithmetic results in a position before the beginning of the valid memory
    location, or when a negative index is used."*

The invariant: C array/pointer access validates *neither* an upper nor a lower
bound. A check that only verifies `index < len` (upper bound) but never
`index >= 0` lets a negative index dereference memory *below* the buffer,
exposing whatever data precedes it (and, as with over-reads, leaked pointers
can bypass ASLR).

## Walkthrough

MITRE's demonstrative example — the bug is the *missing lower-bound check*:

```c
int getValueFromArray(int *array, int len, int index) {
    int value;
    if (index < len) {            // BUG: no check that index >= 0
        value = array[index];     // negative index -> reads before array
    } else {
        printf("Value is: %d\n", array[index]);
        value = -1;
    }
    return value;
}
// Fix: if (index >= 0 && index < len) { ... }
```

Expected behavior: calling with `index = -1` (or any negative value) passes the
`index < len` test and dereferences `array[-1]`, reading the word immediately
preceding the buffer — sensitive-data disclosure or a crash. This is the read
counterpart of [buffer underwrite](buffer-underwrite.md).

## Detection

- AddressSanitizer / Valgrind flag the out-of-bounds read.
- Static analysis catches unchecked signed indices used in array access.

## Mitigation

- Validate **both** bounds: `0 <= index < len`.
- Prefer `size_t` indices only after confirming non-negative provenance; an
  unguarded signed→unsigned conversion can hide the negative value (see
  [signed-to-unsigned conversion error](signed-to-unsigned-conversion-error.md)).
- Use container types that bounds-check.

## References

- [CWE-127: Buffer Under-read (MITRE)](https://cwe.mitre.org/data/definitions/127.html)
