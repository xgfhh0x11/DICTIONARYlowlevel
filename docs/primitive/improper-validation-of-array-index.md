# Improper validation of array index

> Using an untrusted value as an array subscript without confirming it lands inside the array turns a single integer into an out-of-bounds read or write.

## Mechanism

!!! note "Invariant"
    For an array `T arr[N]`, the only defined subscripts are `0 <= i < N`. The C standard makes `arr[i]` outside that range *undefined behavior* — the compiler emits a raw pointer computation `*(arr + i)` with **no implicit bounds check**. The invariant `0 <= i < N` must therefore be enforced by the programmer *before* the access. A check that validates only the upper bound (`i < N`) while ignoring the lower bound silently admits negative indices, and a negative `int` index produces a pointer *before* the array — `arr[-8]` on a 64-bit target reads/writes the bytes 32 below `&arr[0]`. The flaw is the missing or partial validation, not the access itself, which is why CWE-129 lives upstream of the out-of-bounds read/write primitives it produces.

## Walkthrough

CWE-129's canonical example checks only the maximum bound. The `else` branch — meant to be the "rejection" path — actually performs the out-of-bounds access:

```c
int getValueFromArray(int *array, int len, int index) {
  int value;
  // BUG: only checks index < len, never index >= 0
  if (index < len) {
    value = array[index];
  }
  else {
    // attacker reaches here with index >= len; still dereferences array[index]
    printf("Value is: %d\n", array[index]);
    value = -1;
  }
  return value;
}
```

The corrected form enforces *both* edges of the invariant:

```c
int getValueFromArray(int *array, int len, int index) {
  int value;
  if (index >= 0 && index < len) {   // both minimum and maximum bounds
    value = array[index];
  }
  else {
    printf("Index out of bounds\n");
    value = -1;
  }
  return value;
}
```

Concrete reproduction of the negative-index footgun:

```c
#include <stdio.h>
int main(void) {
    int arr[4] = {10, 20, 30, 40};
    int idx = -8;                 // imagine this came from the network
    if (idx < 4) {                // upper-bound-only check: passes!
        printf("%d\n", arr[idx]); // reads *(arr + (-8)) — 32 bytes below arr
    }
    return 0;
}
```

Compile with AddressSanitizer and the access is caught immediately:

??? example "ASan output for the negative-index read"
    ```
    $ gcc -fsanitize=address -g oob.c -o oob && ./oob
    ==12345==ERROR: AddressSanitizer: stack-buffer-underflow on address 0x7ffd...
    READ of size 4 at 0x7ffd... thread T0
        #0 0x... in main oob.c:7
      Address 0x7ffd... is located in stack of thread T0 at offset 0 in frame
        'main' ... 'arr' (line 3)
    ```

!!! warning "Upper-bound-only validation is the classic miss"
    `if (index < len)` *feels* complete but admits every negative value. CERT C **ARR30-C** flags exactly this: rejecting `index < TABLESIZE` without `index >= 0` is undefined behavior. Two safe shapes: (1) check `index >= 0 && index < N`, or (2) make the index a `size_t`, so negative values become huge positives that fail the single `index < N` test — but only do this when the value genuinely cannot be meaningfully negative.

When the index feeds a *write* (`arr[index] = v`) instead of a read, the same missing check yields a controlled relative write — an out-of-bounds write primitive — frequently the first step toward overwriting a return address, function pointer, or heap metadata.

## Detection

- **Static analysis**: data-flow / constraint-based tools (taint from untrusted source to subscript) flag unvalidated indices with high effectiveness.
- **Dynamic analysis**: AddressSanitizer (`-fsanitize=address`) and UBSan's bounds checks (`-fsanitize=bounds`) catch OOB subscripts at runtime; combine with fuzzing for coverage.

## Mitigation

- Validate *both* bounds: `0 <= index < N`. Apply an accept-known-good range and reject everything else.
- Prefer `size_t` indices where negatives are nonsensical (collapses the check to `index < N`), per CERT C ARR30-C.
- Use languages/containers with built-in bounds checking where feasible; keep ASLR/DEP as defense-in-depth, not as a substitute for the check.

## References

- [CWE-129: Improper Validation of Array Index (MITRE)](https://cwe.mitre.org/data/definitions/129.html)
- [CERT C ARR30-C: Do not form or use out-of-bounds pointers or array subscripts](https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules/arrays-arr/arr30-c)
