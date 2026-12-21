# Signed to unsigned conversion error

> A negative signed value cast to an unsigned type wraps to a huge positive number, defeating size/bounds checks — CWE-195.

## Mechanism

!!! note "The invariant"
    Converting a signed integer to an unsigned type of the same width does **not** clamp or error on negative inputs — it reinterprets the two's-complement bit pattern modulo 2^N. So `(unsigned int)(-1)` becomes `0xFFFFFFFF` = **4,294,967,295** on a 32-bit type. Per **CWE-195**, "the product uses a signed primitive and performs a cast to an unsigned primitive, which can produce an unexpected value if the value of the signed primitive cannot be represented using an unsigned primitive."

    The danger is that many APIs return a **signed** value where `-1` means *error*, but the value then flows into a parameter that is **unsigned** — most critically a `size_t` length passed to `memcpy`, `malloc`, `read`, or a loop/bounds check. The implicit conversion turns the error sentinel `-1` into the largest representable size. A "this fits" comparison like `if (len <= sizeof buf)` can also misbehave when `len` is signed-negative but the comparison promotes both sides to unsigned. The result is an out-of-bounds copy or a massively wrong allocation — CWE-195 is "most commonly associated with integer overflow and buffer overflow vulnerabilities."

## Walkthrough

The CWE-195 demonstrative pattern: an error path returns `-1` into an unsigned-typed value, which is then used as a length.

```c
#include <stdio.h>
#include <string.h>

/* Mimics CWE-195: returns -1 on error, but the type is unsigned */
unsigned int readPacketLength(int err) {
    int amount = 0;
    if (err)             /* error path */
        amount = -1;     /* sentinel... silently becomes 0xFFFFFFFF on return */
    return amount;
}

int main(void) {
    char dst[64];
    char src[64] = {0};
    unsigned int len = readPacketLength(1);   /* error -> 4294967295 */

    printf("len = %u\n", len);                /* len = 4294967295   */
    memcpy(dst, src, len);                    /* catastrophic OOB write */
    return 0;
}
```

Compile and run — the conversion is visible, and the `memcpy` overruns:

```bash
$ gcc -g -fsanitize=address conv.c -o conv && ./conv
len = 4294967295
=================================================================
==5481==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffe...
WRITE of size 4294967295 at 0x7ffe... thread T0
    #0 ... in memcpy
    #1 ... in main conv.c:18
```

??? example "How a signedness compare bypasses a bounds check"
    ```c
    int parse_len(void);                 /* attacker can make this return -1 */
    char buf[128];

    int n = parse_len();                 /* n = -1                          */
    if (n > (int)sizeof(buf)) return -1; /* -1 > 128 is FALSE -> check passes */
    read(fd, buf, n);                    /* read() arg is size_t: -1 -> SIZE_MAX */
    ```
    Output of the check in isolation:
    ```bash
    $ printf '%d\n%zu\n' -1 $((0xFFFFFFFFFFFFFFFF))
    -1
    18446744073709551615
    ```
    The signed check `n > 128` passes for `n = -1`, but `read()` sees `SIZE_MAX`.

## Detection

- Compile with `-Wconversion -Wsign-conversion` (GCC/Clang) to surface implicit signed→unsigned narrowing.
- Static analysis against CERT C **INT31-C** ("Ensure that integer conversions do not result in lost or misinterpreted data").
- ASan/UBSan catches the resulting OOB access at runtime even when the conversion itself is "legal" C.

## Mitigation

- Use a consistent type for sizes: prefer `size_t` end-to-end, and check for error sentinels **before** converting.
- Validate ranges explicitly: `if (n < 0 || (size_t)n > sizeof buf) error();` — test the sign *before* the unsigned compare.
- Keep error channels out-of-band (a separate `bool ok` / `errno`) rather than overloading a size value with `-1`.
- Build with [FORTIFY_SOURCE](../mitigation/fortify-source.md) to add runtime length checks to `memcpy`/`read` wrappers.

## References

- [CWE-195: Signed to Unsigned Conversion Error (MITRE)](https://cwe.mitre.org/data/definitions/195.html)
