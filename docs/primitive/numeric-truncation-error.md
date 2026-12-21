# Numeric truncation error

> Casting a value into a smaller integer type drops the high-order bits, so the stored value silently differs from the original.

## Mechanism

When a wider integer is assigned to a narrower one — e.g. `int` to `short`, or
`size_t` to `int` — the high-order bits that do not fit are discarded. The remaining
low bits are reinterpreted in the smaller type, producing a value that may be much
smaller, or (when the truncated value sets the destination's sign bit) negative.
If that corrupted value is then used as an allocation size, a length, a loop bound,
or an array index, downstream code makes a decision based on a number that no longer
matches reality.

!!! note
    CWE-197. As MITRE states, "a primitive is cast to a primitive of a smaller size
    and data is lost in the conversion" — "the high order bits of the large value
    are lost in the conversion, potentially resulting in an unexpected value that is
    not equal to the original value." The classic exploit shape is a 64-bit length
    that is validated, then truncated to 32 (or 16) bits when passed to `malloc`,
    `memcpy`, or a bounds check, so a *small* allocation receives a *large* copy —
    a heap buffer overflow. This is distinct from `integer-overflow-wraparound`
    (arithmetic exceeding the type's range) and overlaps with
    `integer-coercion-error` (signed/unsigned and width mismatches generally).

## Walkthrough

A 64-bit length truncated to a 16-bit `unsigned short`:

```c
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

void copy(unsigned long len_in) {
    unsigned short len = len_in;          /* truncation: keeps low 16 bits */
    char *buf = malloc(len);              /* allocates the SMALL value     */
    printf("requested=%lu, truncated=%u\n", len_in, len);
    memset(buf, 'A', len_in);             /* copies the LARGE value -> OOB */
    free(buf);
}

int main(void) { copy(0x10000 + 8); return 0; }
```

??? example "Expected output"
    ```
    requested=65544, truncated=8
    *** buffer overflow detected ***: terminated   (with _FORTIFY_SOURCE)
    Aborted (core dumped)
    ```

    `0x10008 & 0xFFFF == 0x0008`. `malloc(8)` returns an 8-byte buffer, but the copy
    uses the full `0x10008` length, overflowing the heap.

!!! warning
    Truncation is most dangerous where a value is *checked at one width and used at
    another*. A length validated as a `size_t` against a maximum, then passed to a
    function whose parameter is `int` or `unsigned short`, defeats the check. Pay
    special attention to `size_t` to `int` narrowing in 64-bit code and to any
    explicit `(short)`, `(char)`, `(uint16_t)` casts on lengths/indices.

## Detection

- Compile with `-Wconversion -Wsign-conversion`; GCC/Clang warn on implicit
  narrowing casts.
- Static analyzers (Coverity, clang-tidy `bugprone-narrowing-conversions`,
  cppcheck) flag value-losing conversions.
- Fuzzing with boundary lengths (just over `0x100`, `0x10000`, `0x100000000`)
  surfaces width-dependent crashes.

## Mitigation

- Per CWE-197: "Ensure that no casts, implicit or explicit, take place that move
  from a larger size primitive or a smaller size primitive."
- Validate the value against the destination type's maximum *before* casting
  (e.g. check against `USHRT_MAX` / `INT_MAX`).
- Carry sizes and indices in a single consistent type (`size_t`) end to end; avoid
  re-narrowing once validated.

## References

- [CWE-197: Numeric Truncation Error](https://cwe.mitre.org/data/definitions/197.html)
