# Hardware-assisted AddressSanitizer

> HWASan (`-fsanitize=hwaddress`) stores a random tag in the unused top byte of every pointer and a matching tag per memory granule, so a use-after-free or overflow is caught on access with far lower memory overhead than ASan.

## Mechanism

HWASan is a memory-safety tool similar to AddressSanitizer but built on
**Address Tagging**. On AArch64 the **Top-Byte-Ignore (TBI)** feature lets
software store an arbitrary value in the **8 most significant bits** of a 64-bit
pointer; the CPU ignores those bits when dereferencing. SPARC ADI and **Arm
MTE** provide similar tagging mostly in hardware.

On allocation, HWASan picks a random **TS-bit tag** (typically 4 or 8 bits),
writes it into the pointer's top byte, and stores the same tag in **shadow
memory** for every **TG-byte granule** (the tagging granularity, typically 16 or
64 bytes) of the object. Every instrumented load/store reads the shadow tag for
the accessed granule and compares it against the pointer's top byte.

!!! note "Invariant HWASan enforces"
    A memory access is valid only if **the tag in the pointer's top byte equals
    the tag stored for the granule being accessed**. On `free()`, the region is
    re-tagged (and the pointer's tag is now stale), so a later use-after-free
    sees a mismatch; an out-of-bounds access reaches a neighboring granule that
    was tagged differently at allocation. Either way the mismatch is reported at
    the instant of access — without redzones or a quarantine.

    Detection is **probabilistic**: a random collision goes unnoticed with
    probability `1/(2**TS)` — about **6.25%** with 4-bit tags, **0.39%** with
    8-bit tags. Shadow overhead is `1/TG` of memory (plus alignment), much
    smaller than ASan's 1:8 shadow. For allocations smaller than TG, HWASan uses
    a **short granule**: the real size is stored in the shadow byte and the tag
    is placed in the granule's last byte.

HWASan needs TBI, so it runs natively on AArch64; on x86_64 it emulates tagging
with page aliasing (heap tagging only).

## Walkthrough

**1. Build with the sanitizer** (AArch64 target, instrument at compile and
link):

```text
$ clang --target=aarch64-linux-android30 -fsanitize=hwaddress -O1 -g uaf.c -o uaf
```

**2. Run and read the report.** A mismatch on a freed pointer produces a tag-
diagnostic trace:

??? example "HWASan tag-mismatch report (use-after-free)"
    ```text
    ==1==ERROR: HWAddressSanitizer: tag-mismatch on address 0x... at pc 0x...
    READ of size 4 at 0x... tags: 7a/3c (ptr/mem) in thread T0
        #0 0x... in main uaf.c:4
    ...
    previously allocated here:
        #0 0x... in main uaf.c:2
    Memory tags around the buggy address (one tag corresponds to 16 bytes):
      ... 3c 3c 3c [3c] 3c 3c ...
    ```

    `tags: 7a/3c (ptr/mem)` is the heart of it: the pointer still carries the
    old allocation's tag while the granule has been re-tagged, so the access is
    rejected.

!!! warning "Probabilistic, and a tool not a turnkey defense"
    With 4-bit tags ~1 in 16 stray accesses can alias to the right tag and slip
    through; widen to 8-bit tags or pair with deterministic checks for higher
    assurance. HWASan is primarily a testing/fuzzing tool (lower overhead than
    ASan makes it viable on more workloads), while the *production* version of
    the same idea is hardware [ARM MTE](arm-memory-tagging-extension.md).

## Detection

HWASan is itself the detector: on a tag mismatch it prints the pointer vs.
memory tags, the access size, and the allocation/free stacks, and the shadow
tag-map locates whether the access hit an over/under-flow granule or a freed
region.

## Mitigation

For deployment rather than testing, move to hardware tagging with
[ARM MTE](arm-memory-tagging-extension.md); for non-tagged platforms,
[AddressSanitizer](addresssanitizer.md) gives deterministic (but heavier)
coverage.

## References

- Clang. *Hardware-assisted AddressSanitizer Design Documentation.* —
  <https://clang.llvm.org/docs/HardwareAssistedAddressSanitizerDesign.html>
