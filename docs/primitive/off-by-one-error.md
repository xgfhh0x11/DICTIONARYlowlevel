# Off-by-one error

> A boundary computed as one more (or one less) than the correct value, causing a single element to be read or written just outside the intended range.

## Mechanism

The program uses an incorrect maximum or minimum that differs from the correct value
by exactly one. The two classic shapes are a loop that runs `<= N` instead of `< N`
(touching index `N`, one past the last valid slot) and a buffer sized for `N`
characters that forgets the terminating NUL, so the write of element `N+1` lands one
byte past the allocation. The single out-of-range access is small, but if the
neighbouring byte is meaningful — a length, a flag, allocator metadata, a saved
register byte — that one byte is enough to corrupt program state.

!!! note
    CWE-193. MITRE's definition: "a product calculates or uses an incorrect maximum
    or minimum value that is 1 more, or 1 less, than the correct value." Consequences
    include crashes and, "in the case of overflows involving loop index variables,"
    a high likelihood of infinite loops, plus data corruption and code execution when
    the wrap-around becomes a buffer overflow. The single-byte case is the seed for
    `off-by-null-poison-null-byte` on the glibc heap (the one byte being a `'\0'`) and
    for stack/global one-byte overflows.

## Walkthrough

The textbook loop-bound mistake — `<=` instead of `<`:

```c
#include <stdio.h>
#include <string.h>

int main(void) {
    char buf[8];
    /* off-by-one: i goes 0..8, writing 9 bytes into an 8-byte buffer */
    for (int i = 0; i <= sizeof(buf); i++)
        buf[i] = 'A';
    printf("done\n");
    return 0;
}
```

??? example "Expected output (with stack protector)"
    ```
    $ gcc -fstack-protector-all off.c -o off && ./off
    *** stack smashing detected ***: terminated
    Aborted (core dumped)
    ```

    The write to `buf[8]` is the off-by-one; on many layouts it clobbers the saved
    canary's low byte, tripping the protector.

CWE-193's own example is the missing-terminator allocation:

```c
WidgetList = malloc(numWidgets * sizeof(Widget *));
for (i = 0; i < numWidgets; i++)
    WidgetList[i] = InitializeWidget();
WidgetList[numWidgets] = NULL;   // writes one element past the buffer
```

!!! warning
    Functions whose size argument excludes or includes the NUL inconsistently are a
    perennial source: `strncat` writes up to `n+1` bytes (n chars plus NUL),
    `sprintf` adds a NUL, and `read(fd, buf, sizeof buf)` followed by
    `buf[n] = '\0'` overflows when `n == sizeof buf`. Reserve the extra byte
    explicitly.

## Detection

- ASan / `-fsanitize=address` flags the 1-byte out-of-bounds access precisely.
- `-fstack-protector-all` catches many stack off-by-ones via canary corruption.
- Static analysis (clang-tidy, Coverity) flags `<=`-vs-`<` and NUL-terminator
  sizing patterns.

## Mitigation

- Size buffers as `len + 1` when a terminator is needed; use `<` for index bounds.
- Prefer length-aware APIs (`snprintf`, `strlcpy`) and double-check their NUL
  semantics.
- Build tests under ASan; fuzz boundary-length inputs.

## References

- [CWE-193: Off-by-one Error](https://cwe.mitre.org/data/definitions/193.html)
