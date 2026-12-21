# Use-after-scope

> Using a pointer to a local after its lexical block has ended; the variable's storage is reclaimable by other locals in the same frame even though the function has not returned.

## Mechanism

A local's lifetime in C/C++ ends at the closing brace of the block that declares
it, not when the function returns. The compiler is free to **reuse that stack
slot** for another variable later in the same function. A pointer that captured
the address of an inner-scope variable therefore dangles as soon as control
leaves the block, and a sibling variable can overwrite the bytes underneath it
while the frame is still live.

```c
int *p;
{
    int x = 7;
    p = &x;          /* p captures x's slot */
}                    /* x's lifetime ends here; slot now reusable */
{
    int y = 0x4141;  /* compiler may place y at x's old slot */
    (void)y;
}
use(*p);             /* reads y's bytes, not 7 -- use-after-scope */
```

!!! note
    This differs from `use-after-return`: the function is still executing, so the
    frame exists, but the *specific slot* has been recycled for a later block. It
    is a frequent footgun with loop-body temporaries whose address is stored into
    an outer container, and with `&` of a variable inside an `if`/`for` block.

## Walkthrough

A common real pattern — capturing the address of a loop-scoped temporary:

```c
const char *names[3];
for (int i = 0; i < 3; i++) {
    char tmp[8];
    snprintf(tmp, sizeof tmp, "n%d", i);
    names[i] = tmp;        /* BUG: tmp's scope ends each iteration */
}
/* all names[] now point at the same recycled slot -> garbage */
puts(names[0]);
```

ASan detects this when built with `-fsanitize-address-use-after-scope`: the
compiler emits poison/unpoison markers at each scope boundary, so an access to a
slot whose block has ended traps.

??? example "Building and observing the report"
    ```
    $ clang -fsanitize=address -fsanitize-address-use-after-scope uas.c -o uas
    $ ./uas
    ==7777==ERROR: AddressSanitizer: stack-use-after-scope on address 0x...
        #0 0x... in main uas.c:9
      Address ... is located in stack of thread T0 ...
    ```

## Detection

ASan with `-fsanitize-address-use-after-scope` is the dedicated detector; it is
enabled by default at `-O0` for ASan builds in recent Clang. `-Wdangling-pointer`
(GCC) catches some forms statically. MSan/Valgrind may surface the resulting
uninitialized/garbage reads indirectly.

## Mitigation

Do not store the address of a block-scoped local beyond its block; widen the
variable's scope to match its use, or copy by value into longer-lived storage.
Keep ASan use-after-scope on in test/CI builds.

## References

- [AddressSanitizer — use-after-scope (Clang docs)](https://clang.llvm.org/docs/AddressSanitizer.html)
