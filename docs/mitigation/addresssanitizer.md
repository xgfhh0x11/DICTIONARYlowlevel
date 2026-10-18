# AddressSanitizer

> Compiler instrumentation (`-fsanitize=address`) that uses shadow memory and redzones to catch heap/stack/global overflows and use-after-free at the moment of access.

## Mechanism

!!! note "Why it works"
    Memory-safety bugs are hard to catch because a stray read/write usually still
    lands on *valid* mapped memory — corruption is silent. ASan makes every
    out-of-bounds or freed byte **explicitly un-addressable** and checks every
    load/store against that state.

    It maintains **shadow memory**: 8 bytes of application memory map to 1 shadow
    byte (1:8 scaling). The mapping is a fixed shift + offset; on 64-bit:

    ```
    Shadow = (Mem >> 3) + 0x7fff8000      # 32-bit offset is 0x20000000
    ```

    A shadow byte of `0` means all 8 application bytes are addressable; a negative
    value means all 8 are *poisoned*; `1..7` means only the first *k* bytes of the
    granule are valid (partial-granule, for non-8-aligned objects). Around every
    allocation ASan places poisoned **redzones**; on `free()` it poisons the whole
    region and pushes the chunk onto a **quarantine** queue so the memory is not
    immediately reused — this is what catches **use-after-free**.

    Every memory access the compiler emits is preceded by an instrumentation check:

    ```
    shadow_address = MemToShadow(address);
    if (ShadowIsPoisoned(shadow_address)) ReportError(...);
    ```

    Invariant: *an access to a poisoned granule is reported the instant it
    happens*, turning silent corruption into a deterministic, located abort.

## Walkthrough

**1. Compile with the sanitizer.** Use it at compile *and* link, usually with
`-O1 -g` for readable reports:

```text
$ cat uaf.c
int main(int argc, char **argv) {
  int *array = new int[100];
  delete [] array;
  return array[argc];          // BOOM: use-after-free
}

$ clang++ -fsanitize=address -O1 -g uaf.c -o uaf
$ ./uaf
```

**2. Read the report.** ASan prints the bug class, the faulting access, and the
allocation/free stacks (output from the clang documentation):

??? example "AddressSanitizer heap-use-after-free report"
    ```text
    ==9442== ERROR: AddressSanitizer heap-use-after-free on address 0x7f7ddab8c084
    READ of size 4 at 0x7f7ddab8c084 thread T0
        #0 0x403c8c in main example_UseAfterFree.cc:4
    freed by thread T0 here:
        #0 0x404704 in operator delete[](void*) ??:0
        #1 0x403c53 in main example_UseAfterFree.cc:4
    previously allocated by thread T0 here:
        #0 0x404544 in operator new[](unsigned long) ??:0
        #1 0x403c43 in main example_UseAfterFree.cc:2
    ```

The same machinery reports `heap-buffer-overflow`, `stack-buffer-overflow`, and
`global-buffer-overflow` when an access lands in a redzone shadow byte.

!!! warning "A debugging tool, not a runtime defense"
    ASan has ~2x slowdown and large memory overhead; the quarantine and redzones
    are finite, so a far-out-of-bounds or carefully sized access can skip a
    poisoned region. It is meant for fuzzing/CI, not production hardening — for
    that see [HWASan](hardware-assisted-addresssanitizer.md) or
    [ARM MTE](arm-memory-tagging-extension.md).

## Detection

ASan itself *is* the detector; on a finding it aborts and prints the shadow-byte
map around the access, which pinpoints whether the access hit a left/right
redzone, freed, or partial granule.

## References

- Clang. *AddressSanitizer.* — <https://clang.llvm.org/docs/AddressSanitizer.html>
- Google sanitizers wiki. *AddressSanitizer algorithm.* —
  <https://github.com/google/sanitizers/wiki/AddressSanitizerAlgorithm>
