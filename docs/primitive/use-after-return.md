# Use-after-return

> Dereferencing a pointer to a local variable after its function has returned; the stack frame is gone and the slot is reused by later calls.

## Mechanism

A function's automatic variables live in its stack frame. When the function
returns, that frame is logically destroyed and its memory is reused by the *next*
function called at the same (or deeper) stack depth. A pointer to a local that
escapes the function — returned, stored in a global, or stashed in a callback —
therefore becomes a `dangling-pointer` the moment the function returns. The
classic bug is returning the address of a local:

```c
char *get(void) {
    char buf[16];
    snprintf(buf, sizeof buf, "secret");
    return buf;            /* returns address of a frame that is about to die */
}
```

!!! note
    This is the stack analogue of `use-after-free`: instead of the heap allocator
    recycling a chunk, the *call mechanism* recycles the frame. The leaked/used
    bytes are whatever the next call writes there, so the corruption is timing- and
    call-graph-dependent, which makes it both flaky and easy to overlook.

## Walkthrough

The value survives just long enough to fool naive testing, then is clobbered by
the next call:

```c
#include <stdio.h>
char *get(void) {
    char buf[16];
    snprintf(buf, sizeof buf, "secret");
    return buf;                     /* UAR: buf belongs to a dead frame */
}
int main(void) {
    char *p = get();
    printf("%s\n", p);              /* may print "secret" by luck ... */
    char other[16] = "AAAAAAAAAAAAAAA";  /* reuses the same frame slot */
    printf("%s\n", p);              /* now prints garbage / "AAAA..." */
}
```

AddressSanitizer detects this with a **fake-stack** scheme: when
`detect_stack_use_after_return` is on, escaping locals are placed in a separately
managed "fake stack" region that is poisoned on return, so a later access traps
instead of silently reusing real frame memory.

??? example "Enabling and observing ASan UAR detection"
    ```
    $ clang -fsanitize=address uar.c -o uar
    $ ASAN_OPTIONS=detect_stack_use_after_return=1 ./uar
    ==4242==ERROR: AddressSanitizer: stack-use-after-return on address 0x...
        #0 0x... in main uar.c:11
      Address ... is located in stack of thread T0 at offset ... in frame
        #0 0x... in get() uar.c:3
    ```
    Compiler control: `-fsanitize-address-use-after-return=(never|runtime|always)`;
    runtime control: `ASAN_OPTIONS=detect_stack_use_after_return=1` (default on
    Linux).

## Detection

ASan with `detect_stack_use_after_return=1` (and the matching
`-fsanitize-address-use-after-return` mode) is the reliable detector; compilers
warn via `-Wreturn-local-addr` / `-Wdangling-pointer` for the obvious
"return &local" form. Static analyzers flag escaping addresses of automatics.

## Mitigation

Never let a pointer to an automatic escape its frame — return by value, take a
caller-provided buffer, or heap-allocate with explicit ownership. Enable the
compiler warnings as errors and ship test/CI builds with ASan UAR detection on.

## References

- [AddressSanitizer — use-after-return / use-after-scope (Clang docs)](https://clang.llvm.org/docs/AddressSanitizer.html)
- [CWE-562: Return of Stack Variable Address](https://cwe.mitre.org/data/definitions/562.html)
