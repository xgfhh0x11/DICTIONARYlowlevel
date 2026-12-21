# Heap buffer overflow

> Writing past a heap-allocated buffer, corrupting adjacent heap data, allocator metadata, or neighbouring objects.

## Mechanism

Per MITRE: "A heap overflow condition is a buffer overflow, where the buffer that can be
overwritten is allocated in the heap portion of memory, generally meaning that the buffer
was allocated using a routine such as `malloc()`." Writing past the chunk's bounds is an
out-of-bounds write that corrupts adjacent heap data.

!!! note
    CWE-122 is ChildOf both CWE-787 (Out-of-bounds Write) and CWE-788. The corruption can
    overwrite a neighbouring object's **function pointers, C++ virtual method tables, or
    GOT entries**, or the allocator's own inline metadata (chunk `size`, `prev_size`,
    `fd`/`bk`), which is the entry point to the whole `house-of-force`/unlink family.

## Walkthrough

MITRE's Example 1 (C):

```c
#define BUFSIZE 256
int main(int argc, char **argv) {
  char *buf;
  buf = (char *)malloc(sizeof(char)*BUFSIZE);
  strcpy(buf, argv[1]);   // no check that argv[1] fits in 256 bytes
}
```

A second MITRE example is an encoding-expansion bug: allocating `4*sizeof(char)*MAX_SIZE`
while an ampersand-encoding expands input by 5 (not 4) characters overflows on input with
many `&`. Under ASan such a copy reports a **heap-buffer-overflow** with a redzone READ or
WRITE diagnostic. To turn the overflow into control, the attacker first arranges heap
layout (see `heap-grooming-feng-shui`) so the overflow lands on a chosen target.

## Detection

AddressSanitizer (poisoned redzones around heap chunks → "heap-buffer-overflow"); hardened
allocators and guard pages; static analysis. glibc's own integrity checks (`malloc():
corrupted top size`, `corrupted size vs. prev_size`) abort on metadata corruption.

## Mitigation

Memory-safe / bounds-checked languages; compiler protections (`/GS`, `_FORTIFY_SOURCE`);
ASLR and PIE; length-bounded APIs (`snprintf`, `strlcpy`) instead of `strcpy`/`sprintf`;
validate input bounds.

## References

- [CWE-122: Heap-based Buffer Overflow](https://cwe.mitre.org/data/definitions/122.html)
