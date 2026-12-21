# Integer overflow to buffer overflow

> An arithmetic overflow in a size calculation causes a smaller-than-intended allocation, so later writes that assume the full requested size run off the end of the buffer.

## Mechanism

!!! note "Invariant: the size used to *allocate* and the size used to *write* must be the same value"
    This is the compound weakness **CWE-680**. It chains a primary
    [integer overflow/wraparound](integer-overflow-wraparound.md) (**CWE-190**) into a
    resultant out-of-bounds write (**CWE-119 / CWE-787**). The root cause is that the byte
    count `n * sizeof(T)` is computed in a fixed-width integer type. When the mathematical
    product exceeds the type's maximum, it wraps modulo `2^width`, so `malloc()` receives a
    *small* argument and returns a *small* buffer. The surrounding code, however, still believes
    it owns `n` elements and indexes/copies up to `n`, writing past the end of the undersized
    region. The overflow does not corrupt anything by itself — it silently breaks the equality
    between "size allocated" and "size written," and that broken invariant is the bug.

## Walkthrough

The canonical MITRE CWE-680 example: `num_imgs` is attacker-influenced and the multiplication
`sizeof(img_t) * num_imgs` overflows.

```c
img_t table_ptr;        /* struct containing img data, 10kB each */
int   num_imgs;
...
num_imgs  = get_num_imgs();
table_ptr = (img_t*)malloc(sizeof(img_t) * num_imgs);
...
```

If `sizeof(img_t)` is 10240 (0x2800) and an attacker supplies `num_imgs = 0x40000` on a target
where the multiplication is done in a 32-bit `size_t`:

```
0x2800 * 0x40000 = 0xA0000000  (2.5 GiB) -> fits in 32 bits, huge alloc, but...
0x2800 * 0x6334  = 0xFFFD3000  -> still fits
0x2800 * 0x6667  = 0x1_0000_5800 -> truncates to 0x00005800 (22 KiB)
```

so a request that *should* have reserved gigabytes instead yields a ~22 KiB buffer, while the
loop that fills `table_ptr[0..num_imgs-1]` walks far past it.

!!! warning "`sizeof` returns `size_t`, but the count is often `int`"
    The product's type is whatever the *operands* promote to. Mixing a signed `int` count with
    an unsigned `size_t` `sizeof` promotes to `size_t`, but a negative or very large `int`
    still produces a wrapped value. Always validate the count *before* multiplying.

The CERT C rule **INT30-C** gives the precondition-check pattern: verify the multiplication
cannot exceed `SIZE_MAX` before performing it.

```c
/* Noncompliant: product may wrap before reaching malloc() */
pen->vertices = malloc(pen->num_vertices * sizeof(cairo_pen_vertex_t));

/* Compliant: check the upper bound first */
if (pen->num_vertices > SIZE_MAX / sizeof(cairo_pen_vertex_t)) {
   /* Handle error */
}
pen->vertices = malloc(pen->num_vertices * sizeof(cairo_pen_vertex_t));
```

??? example "Reproducing the undersized allocation under AddressSanitizer"
    ```c
    #include <stdint.h>
    #include <stdlib.h>
    #include <string.h>

    int main(void) {
        uint32_t n = 0x6667;          /* attacker-controlled count */
        size_t   bytes = (uint32_t)(0x2800u * n);  /* wraps in 32 bits */
        char    *buf = malloc(bytes); /* tiny: 0x5800 bytes */
        memset(buf, 'A', 0x2800u * (size_t)n);     /* writes ~640 MiB */
        return 0;
    }
    ```
    ```
    $ clang -m32 -fsanitize=address int680.c -o int680 && ./int680
    ==1==ERROR: AddressSanitizer: heap-buffer-overflow ... WRITE of size ...
        #0 ... in main int680.c
        0x... is located 0 bytes to the right of 22528-byte region
    ```
    ASan reports the write as "to the right of" the *actual* (wrapped) region size, exposing
    the mismatch between the requested and allocated lengths.

## Detection

- **SAST**: flag `malloc`/`calloc`/`memcpy` size arguments that are products/sums of
  non-constant integers without a preceding bounds check (taint source → allocation sink).
- **Runtime**: compile with AddressSanitizer (`-fsanitize=address`) or
  UndefinedBehaviorSanitizer (`-fsanitize=integer`) to catch the wrap and the OOB write.
- Prefer `calloc(n, size)`, which is required to detect `n * size` overflow internally.

## Mitigation

- Use checked-arithmetic builtins: C23 `<stdckdint.h>` `ckd_mul`, or
  `__builtin_mul_overflow` (GCC/Clang).
- Apply the INT30-C precondition: `if (n > SIZE_MAX / size) { error; }`.
- Use `calloc()` / `reallocarray()` instead of hand-rolled `malloc(n * size)`.
- Validate the element count against a domain-specific maximum before any size arithmetic.

## References

- [CWE-680: Integer Overflow to Buffer Overflow](https://cwe.mitre.org/data/definitions/680.html) — MITRE
- [CWE-190: Integer Overflow or Wraparound](https://cwe.mitre.org/data/definitions/190.html) — MITRE
- [CERT C INT30-C: Ensure that unsigned integer operations do not wrap](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/integers-int/int30-c) — SEI CERT
