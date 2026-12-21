# Global/BSS buffer overflow

> Out-of-bounds write past a global or static buffer in .data/.bss, corrupting adjacent global state.

## Mechanism

A global or file-static buffer lives in the `.data` (initialized) or `.bss`
(zero-initialized) segment, allocated before `main()` runs — not on the heap and not via
`malloc()`. Writing past its bounds is an out-of-bounds write (CWE-787/CWE-788) into
adjacent globals, which can corrupt neighbouring global state, function pointers, or saved
data.

!!! note
    This is categorically distinct from `heap-buffer-overflow` (CWE-122): the storage is
    static program memory laid out at link time, not allocator-managed chunks. Adjacency is
    therefore determined by the linker, not by a runtime allocator, which makes it
    deterministic but harder to groom.

## Walkthrough

Microsoft's ASan documentation triggers a global-buffer-overflow with an out-of-bounds
index on a global array:

```c
double x[5];
int main() {
    int rc = (int) x[5];  // Boom! -- reads one element past x[4]
    return rc;
}
```

Built with `cl ... /fsanitize=address`, AddressSanitizer reports a **global-buffer-overflow**.
The same doc covers file-static and function-static variants. Compilers "generate metadata
for any variable in the `.data` or `.bss` sections … allocated in memory before `main()`
starts," and because C allows the same global to be declared with different types/sizes
across translation units (the linker picks the largest), ASan reports at the *access*
regardless of object-file link order.

!!! warning
    For uninitialized globals placed in the COMMON section, ASan cannot insert redzones, so
    GCC's `-fno-common` is needed to move them into `.bss` proper for instrumentation.

## Detection

AddressSanitizer places poisoned redzones around global objects; an access landing in a
redzone (shadow byte `0xf9`) is reported as global-buffer-overflow. `-fno-common` makes
uninitialized globals instrumentable.

## Mitigation

Bounds-validate indices and lengths; compile with ASan during testing (plus `-fno-common`);
`_FORTIFY_SOURCE` for fortified string/mem functions; avoid unbounded copies into
fixed-size global buffers.

## References

- [Error: global-buffer-overflow (Microsoft Learn)](https://learn.microsoft.com/en-us/cpp/sanitizers/error-global-buffer-overflow?view=msvc-170)
- [CWE-787: Out-of-bounds Write](https://cwe.mitre.org/data/definitions/787.html)
