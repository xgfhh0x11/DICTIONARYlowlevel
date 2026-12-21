# Out-of-bounds write

> Writing data past the end (or before the beginning) of an intended buffer, corrupting whatever adjacent memory the allocator or compiler placed there.

## Mechanism

An out-of-bounds (OOB) write happens when code stores data at a memory
location outside the bounds of the buffer it intended to write to. The buffer
has a defined size and starting address; the write either advances past the
last valid index or, less commonly, precedes the first valid index. Either way
the store lands on memory that belongs to *something else* — an adjacent
allocation, allocator metadata, a saved register, or a return address.

!!! note
    The broken invariant is simple: **every store must fall within
    `[base, base + size)` of its target object**. C and C++ do not enforce this
    at runtime, so the invariant lives only in the programmer's arithmetic. It is
    violated whenever the index, length, or size used for the write was computed
    without (or with incorrect) bounds checking. CWE-787 enumerates the usual
    root causes: insufficient bounds checking, incorrect size calculations,
    off-by-one errors in loop or index conditions, unchecked input lengths, and
    integer overflows that produce an undersized allocation. The consequence is
    not merely a crash — because the adjacent memory is often *meaningful*
    (function pointers, list pointers, sizes, return addresses), a controlled OOB
    write is a direct stepping-stone to control-flow hijack.

OOB write is the parent weakness of nearly every memory-corruption primitive in
this knowledge base. A stack buffer overflow is an OOB write into the stack
frame; a heap buffer overflow is an OOB write into the next chunk's metadata; an
off-by-one is an OOB write of a single byte. Treating them all as instances of
CWE-787 clarifies that the *exploitation* differs only by what lives next to the
target.

## Walkthrough

The canonical CWE-787 illustration is an array indexed one element past its
bounds:

```c
int id_sequence[3];   /* valid indices: 0, 1, 2 */

id_sequence[0] = 123;
id_sequence[1] = 234;
id_sequence[2] = 345;
id_sequence[3] = 456;  /* OUT OF BOUNDS: writes 4 bytes past the array */
```

The write to `id_sequence[3]` stores into the memory immediately following the
array. On the stack that memory might be another local, a saved frame pointer,
the canary, or the saved return address — which is why a seemingly harmless
off-by-one can become code execution.

A more realistic form is an unchecked copy whose length comes from input:

```c
void copy(char *src, size_t n) {
    char dst[64];
    memcpy(dst, src, n);   /* if n > 64, OOB write past dst */
}
```

??? example "Detecting an OOB write with AddressSanitizer"
    ```text
    $ gcc -fsanitize=address -g oob.c -o oob && ./oob
    =================================================================
    ==12345==ERROR: AddressSanitizer: stack-buffer-overflow on address 0x7ffd...
    WRITE of size 4 at 0x7ffd... thread T0
        #0 0x... in main oob.c:8
      Address 0x7ffd... is located in stack of thread T0 at offset 28
      in frame #0 main
      This frame has 1 object(s):
        [16, 28) 'id_sequence' <== Memory access at offset 28 overflows this variable
    SUMMARY: AddressSanitizer: stack-buffer-overflow oob.c:8 in main
    ```
    ASan reports the *write* of size 4, the overflowed object, and the exact
    line — turning silent corruption into an immediate, diagnosable abort.

!!! warning
    An OOB write that does not crash is the dangerous case. Writing a few bytes
    past a heap buffer may corrupt the *next* chunk's size or `fd`/`bk` pointers
    without any immediate fault; the process keeps running and the corruption is
    only "cashed in" on a later `malloc`/`free`. Absence of a crash is not
    evidence of safety.

## Detection

AddressSanitizer (`-fsanitize=address`), Valgrind/Memcheck, and guard-page
allocators flag the write at the moment it crosses the boundary.
`-fsanitize=bounds` (UBSan) catches array-index OOB writes the compiler can prove
out of range. Static analyzers and fuzzers (libFuzzer, AFL++) drive the OOB path
and surface it as a reproducible crash.

## Mitigation

Validate every index and length against the destination's real size before the
write; prefer bounded APIs (`snprintf`, `strlcpy`, explicit `n` checks) and
size-aware containers (`std::vector::at`, Rust slices). Compile with
`_FORTIFY_SOURCE=2/3`, stack canaries, and ASan in test builds. None of these
removes the bug — they convert it from silent corruption into a controlled abort.

## References

- [CWE-787: Out-of-bounds Write (MITRE)](https://cwe.mitre.org/data/definitions/787.html)
