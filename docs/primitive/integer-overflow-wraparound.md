# Integer overflow / wraparound

> An arithmetic result that exceeds its integer type's range wraps modulo 2^N, so a "bigger" value becomes a tiny or negative one — most dangerously when that value is a size or length.

## Mechanism

!!! note "Invariant"
    Fixed-width integers can only hold values in a bounded range. The code assumes a calculation grows monotonically — that `a + b >= a`, or that `count * size` is at least `size`. Hardware violates that assumption: unsigned arithmetic is defined to wrap modulo 2^N (e.g. `UINT_MAX + 1 == 0`), and signed overflow is undefined behavior the compiler may exploit. The security failure happens when the wrapped result is used as a **size, length, or index**: a multiplication that should yield gigabytes wraps to a few bytes, `malloc` returns a tiny buffer, and the subsequent loop — still using the *intended* large count — writes far past it. The bug is the unchecked arithmetic, not the eventual copy.

## Walkthrough

CWE-190's allocation example is the archetype — the product `sizeof(img_t) * num_imgs` overflows before `malloc` ever sees it:

```c
img_t table_ptr;
int num_imgs;
num_imgs = get_num_imgs();                       // attacker-influenced
table_ptr = (img_t*)malloc(sizeof(img_t)*num_imgs); // BUG: product can wrap
```

The real OpenSSH challenge-response bug shows the consequence concretely:

```c
nresp = packet_get_int();                  // attacker controls nresp
if (nresp > 0) {
    response = xmalloc(nresp*sizeof(char*)); // nresp * 4 wraps to small value
    for (i = 0; i < nresp; i++)              // loop still runs nresp times
        response[i] = packet_get_string(NULL); // heap overflow
}
```

With `nresp = 1073741824` and 4-byte pointers, `nresp * sizeof(char*) = 2^32 ≡ 0`, so `xmalloc(0)` returns a minimal allocation while the loop writes `nresp` pointers into it — a controlled heap overflow.

The same hazard appears in a bytes-received counter that wraps below its sentinel:

```c
short int bytesRec = 0;
char buf[SOMEBIGNUM];
while (bytesRec < MAXGET) {            // BUG: bytesRec is a short
    bytesRec += getFromInput(buf+bytesRec); // wraps past SHRT_MAX, stays < MAXGET
}
```

Once `bytesRec` overflows `SHRT_MAX (32767)` it becomes negative, the `< MAXGET` test stays true forever, and `buf + bytesRec` walks out of bounds.

??? example "Reproducing unsigned size wrap"
    ```c
    #include <stdio.h>
    #include <stdlib.h>
    int main(void) {
        unsigned int count = 0x40000000;          // 2^30
        size_t need = count * 4u;                 // 2^32 -> wraps to 0 on 32-bit size_t
        printf("count=%u need=%zu\n", count, need);
        void *p = malloc(need);                   // tiny / zero allocation
        printf("malloc(%zu) = %p\n", need, p);
        return 0;
    }
    ```
    On a target with 32-bit `size_t`, `need` prints `0`, and writing `count` elements through `p` overruns the heap.

!!! warning "Check before you multiply, not after"
    Testing `if (count * size > LIMIT)` is useless — the multiply has already wrapped. Use a *precondition* test (CERT C INT30-C): `if (count != 0 && size > SIZE_MAX / count) { /* error */ }`, or a checked-arithmetic builtin: `if (ckd_mul(&need, count, size)) { /* error */ }` (C23 `<stdckdint.h>`) / `__builtin_mul_overflow`.

CERT C **INT30-C** gives the canonical safe-addition shape:

```c
#include <limits.h>
void func(unsigned int ui_a, unsigned int ui_b) {
   unsigned int usum;
  if (UINT_MAX - ui_a < ui_b) {   // precondition: would wrap?
    /* Handle error */
  } else {
    usum = ui_a + ui_b;
  }
}
```

## Detection

- UBSan (`-fsanitize=signed-integer-overflow,unsigned-integer-overflow`) traps overflow at runtime; pair with fuzzing.
- Static analyzers track size calculations from untrusted input into allocators.

## Mitigation

- Validate numeric input against explicit min/max ranges before use.
- Replace raw `a*b` / `a+b` size math with checked builtins (`__builtin_mul_overflow`, C23 `ckd_*`) or vetted libraries.
- Use precondition tests (INT30-C) rather than post-hoc result checks; prefer types wide enough that the operands cannot wrap.

## References

- [CWE-190: Integer Overflow or Wraparound (MITRE)](https://cwe.mitre.org/data/definitions/190.html)
- [CERT C INT30-C: Ensure that unsigned integer operations do not wrap](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/integers-int/int30-c)
