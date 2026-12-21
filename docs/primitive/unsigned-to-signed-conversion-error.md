# Unsigned to signed conversion error

> Casting a large unsigned value to a signed type produces a negative number, which downstream code treats as a small/in-bounds value or as a backward index.

## Mechanism

C's integer conversions are defined by value when representable and
implementation-defined (in practice, modular reinterpretation of the bit pattern)
when not. A large unsigned quantity whose top bit is set becomes a **negative**
signed value: `(int)0xFFFFFFFFu == -1`. CWE-196 captures the danger:

!!! note
    "Although less frequent an issue than signed-to-unsigned conversion,
    unsigned-to-signed conversion can be the perfect precursor to dangerous
    buffer underwrite conditions that allow attackers to move *down* the stack
    where they otherwise might not have access in a normal buffer overflow
    condition." — CWE-196

The bug bites in two classic ways. (1) A length or size arrives as `unsigned`,
is validated against an upper bound, then is *stored or passed as `int`*; the
sign flip turns a huge size into a negative one that passes a `len < MAX` check
but is later re-widened to a huge `size_t` in `memcpy`. (2) A negative value is
used directly as an array index, producing a **buffer underwrite** below the
object.

## Walkthrough

A minimal underwrite via sign flip:

```c
void copy_in(unsigned int user_len, char *src) {
    char buf[256];
    int len = (int)user_len;          /* 0xFFFFFFFF -> -1 */
    if (len < (int)sizeof(buf)) {     /* -1 < 256  : check PASSES */
        memcpy(buf, src, len);        /* len promoted to size_t -> 0xFFFF... */
    }                                 /* gigantic copy -> overflow/crash */
}
```

The signed comparison `len < 256` is satisfied because `len` is negative, yet
`memcpy`'s third argument is `size_t`, so the negative `int` is sign-extended and
re-interpreted as an enormous unsigned length.

Negative-index underwrite:

```c
int idx = (int)attacker_unsigned;     /* becomes negative */
table[idx] = value;                   /* writes BELOW table -> CWE-124 underwrite */
```

??? example "Observing the conversion"
    ```c
    unsigned int u = 0xFFFFFFFFu;
    printf("%d\n", (int)u);    /* -1 */
    printf("%zu\n", (size_t)(int)u);  /* 18446744073709551615 on 64-bit */
    ```

## Detection

Compile with `-Wconversion -Wsign-conversion` to flag implicit narrowing/sign
changes; UBSan (`-fsanitize=signed-integer-overflow,implicit-conversion`) and
static analyzers (Coverity, clang-analyzer) report suspicious signed/unsigned
mixes. Fuzzing with boundary values (`0x7FFFFFFF`, `0x80000000`, `0xFFFFFFFF`)
surfaces the flip at runtime.

## Mitigation

Keep sizes and indices in `size_t`/`unsigned` end-to-end; validate with
comparisons in the *same signedness* as later use; reject values above a sane
maximum *before* any cast. Use checked-arithmetic helpers and avoid using signed
`int` for lengths derived from untrusted input.

## References

- [CWE-196: Unsigned to Signed Conversion Error](https://cwe.mitre.org/data/definitions/196.html)
