# Integer coercion error

> Casting, extending, or truncating an integer between types changes its value or sign in a way the surrounding logic did not expect, often turning a passed bounds check into an overflow.

## Mechanism

!!! note "Invariant"
    Every implicit or explicit conversion between integer types must preserve the value, or the programmer must have proven the value fits the destination. C breaks this silently: assigning a wider type to a narrower one *truncates*, assigning a narrow signed type to a wider one *sign-extends*, and mixing signed/unsigned reinterprets the bit pattern. CWE-192 groups these three mechanisms — **type casting**, **extension**, and **truncation**. The danger is *temporal*: a value is validated in one type (where it looks safe), then coerced into another type where the same bits mean something else — a small signed value becomes a huge unsigned `size_t`, or a checked `short` truncates a larger quantity. The bounds check guards the wrong representation.

## Walkthrough

CWE-192's sign-extension example shows a value passing an upper-bound check, then becoming enormous when widened into an unsigned type used as a length:

```c
int GetUntrustedInt() {
    return(0x0000FFFF);
}

void main(int argc, char **argv) {
    char path[256];
    short s;
    unsigned int sz;

    s = GetUntrustedInt();   // 0x0000FFFF stored into a 16-bit short -> -1
    if (s > 256) {           // -1 > 256 is false: check PASSES
        DiePainfully("go away!\n");
    }

    sz = s;                  // BUG: short -1 converts to unsigned 4294967295
    input = GetUserInput("Enter pathname:");
    strncpy(path, input, sz); // copies up to 4 GB into a 256-byte buffer
    path[255] = '\0';
    printf("Path is: %s\n", path);
}
```

Two coercions chain: truncating `0x0000FFFF` into a `short` yields `-1`, which sails through `s > 256`; then `sz = s` sign-converts `-1` into `4294967295`, so `strncpy` runs wildly past `path[256]`.

The CWE-192 `malloc` variant shows the same trap on the allocation side:

```c
int numHeaders;
PacketHeader *headers;
numHeaders = packet->headers;       // attacker-controlled signed int

if (numHeaders > 100) {             // only the upper edge is checked
    ExitError("too many headers!");
}
// numHeaders == -3 passes the check; multiply then coerce to size_t
headers = malloc(numHeaders * sizeof(PacketHeader));
ParsePacketHeaders(packet, headers);
```

A negative `numHeaders` skips the `> 100` guard, and the product is converted to `size_t` for `malloc` — becoming an immense request that fails (DoS) or, after wrap, a tiny allocation that the parse loop overruns.

CERT C **INT31-C** isolates the unsigned→signed truncation in its purest form:

```c
#include <limits.h>
void func(void) {
  unsigned long int u_a = ULONG_MAX;
  signed char sc;
  sc = (signed char)u_a;   // BUG: truncates to a misinterpreted value
}
```

Its compliant fix range-checks before the cast:

```c
#include <limits.h>
void func(void) {
  unsigned long int u_a = ULONG_MAX;
  signed char sc;
  if (u_a <= SCHAR_MAX) {
    sc = (signed char)u_a;   // proven to fit
  } else {
    /* Handle error */
  }
}
```

!!! warning "Validate in the type that will actually be used"
    Checking a value as `short` or `int` and then using it as `size_t`/`unsigned` is the recurring footgun. Either validate the value *in its final type*, or convert first and validate after. A bound that is correct for a signed type can be meaningless once the value is reinterpreted as unsigned.

## Detection

- Compiler warnings: `-Wconversion -Wsign-conversion` surface implicit narrowing and sign changes; explicit casts silence them, so audit casts manually (INT31-C notes the cast "eliminates the warning" without fixing the bug).
- UBSan (`-fsanitize=implicit-conversion`) flags lossy implicit conversions at runtime.

## Mitigation

- Range-check a value against the destination type's limits (`SCHAR_MAX`, `UINT_MAX`, …) *before* converting.
- Design data flow so multiple/complex casts are unnecessary (CWE-192 architecture guidance); keep one well-understood representation across a bounds check and its use.
- Prefer languages/types that trap ambiguous conversions where feasible.

## References

- [CWE-192: Integer Coercion Error (MITRE)](https://cwe.mitre.org/data/definitions/192.html)
- [CERT C INT31-C: Ensure that integer conversions do not result in lost or misinterpreted data](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/integers-int/int31-c)
