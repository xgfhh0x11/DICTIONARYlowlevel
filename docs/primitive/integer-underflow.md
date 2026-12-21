# Integer underflow

> Subtracting past a type's minimum representable value wraps the result around to a large positive (or otherwise wrong) value instead of going negative.

## Mechanism

!!! note "Invariant: a subtraction's result must stay within the type's representable range"
    This is **CWE-191** (Integer Underflow / Wrap or Wraparound). Fixed-width integers obey
    modular arithmetic: when `a - b` produces a value below the type's minimum, the result
    *wraps* to the opposite end of the range rather than producing the true (out-of-range)
    answer. For **unsigned** types the minimum is 0, so any `a - b` with `a < b` wraps to
    `a - b + 2^width` — a huge positive number. For **signed** types, decrementing past
    `INT_MIN` wraps to `INT_MAX` (and is undefined behavior in C). The danger is that the
    wrapped value is then trusted as a length, index, or loop bound, so an apparently tiny or
    negative quantity becomes an attacker-favorable large one. It is the unsigned/length case
    that most often feeds an
    [integer-overflow-to-buffer-overflow](integer-overflow-to-buffer-overflow.md) or an
    out-of-bounds access.

## Walkthrough

MITRE's CWE-191 signed example: starting at `INT_MIN` and subtracting 1 wraps to `INT_MAX`.

```c
#include <stdio.h>
#include <stdbool.h>
main (void)
{
  int i;
  i = -2147483648;   /* INT_MIN for 32-bit signed int */
  i = i - 1;         /* wraps to 2147483647 (INT_MAX) */
  return 0;
}
```

The more dangerous case is an *unsigned* underflow used as a size. CWE-191 Example 2:

```c
int a = 5, b = 6;
size_t len = a - b;   /* a - b == -1, but size_t is unsigned */
char buf[len];        /* len wraps to ~SIZE_MAX -> enormous VLA */
```

`5 - 6` is `-1`; converting to `size_t` yields `0xFFFFFFFFFFFFFFFF`, so the variable-length
array (or a subsequent `malloc(len)` / `memcpy(dst, src, len)`) is asked for ~16 EiB.

!!! warning "The classic `len - headersize` parse bug"
    Length subtractions on untrusted input are the most common real-world trigger:
    ```c
    size_t payload = packet_len - HEADER_SIZE;   /* if packet_len < HEADER_SIZE -> wraps */
    memcpy(dst, packet + HEADER_SIZE, payload);  /* copies ~SIZE_MAX bytes */
    ```
    Always check `packet_len >= HEADER_SIZE` *before* subtracting.

CERT C **INT30-C** gives the precondition pattern for unsigned subtraction: compare operands
first, never subtract and then test the (already-wrapped) difference.

```c
/* Noncompliant: udiff may have already wrapped */
void func(unsigned int ui_a, unsigned int ui_b) {
   unsigned int udiff = ui_a - ui_b;  /* ... */
}

/* Compliant: order operands before subtracting */
void func(unsigned int ui_a, unsigned int ui_b) {
   unsigned int udiff;
   if (ui_a < ui_b){
      /* Handle error */
   } else {
      udiff = ui_a - ui_b;
   }
   /* ... */
}
```

??? example "Observing the wrap"
    ```c
    #include <stdio.h>
    int main(void) {
        unsigned int a = 5, b = 6;
        printf("%u\n", a - b);   /* prints 4294967295 on a 32-bit unsigned int */
        size_t len = (size_t)(a - b);
        printf("%zu\n", len);    /* 18446744073709551615 on LP64 */
        return 0;
    }
    ```
    The first print already shows the unsigned `int` wrap to `UINT_MAX`; widening to `size_t`
    sign-extends the `-1` to `SIZE_MAX`.

## Detection

- **SAST / UBSan**: `-fsanitize=integer` (Clang) flags signed overflow and unsigned wrap at
  runtime; static analyzers flag `unsigned`/`size_t` results of subtraction reaching length sinks.
- Audit every `len - k` / `a - b` whose result is used as a size, index, or loop bound.

## Mitigation

- Validate operand ordering first: `if (a < b) error; else d = a - b;` (INT30-C).
- For signed types, avoid relying on wrap; check `a < INT_MIN + b` before `a - b` (INT32-C).
- Use checked builtins (`__builtin_sub_overflow`, C23 `ckd_sub`) where available.
- Treat lengths derived from untrusted input as suspect until range-checked.

## References

- [CWE-191: Integer Underflow (Wrap or Wraparound)](https://cwe.mitre.org/data/definitions/191.html) — MITRE
- [CERT C INT30-C: Ensure that unsigned integer operations do not wrap](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/integers-int/int30-c) — SEI CERT
