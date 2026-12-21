# io_uring fixed-buffer OOB physical memory access (CVE-2023-2598)

> A faulty folio-coalescing optimization in io_uring fixed-buffer registration lets a buffer that is one physical page mapped many times be treated as physically contiguous, so `READ_FIXED`/`WRITE_FIXED` read and write physical memory past that page.

## Mechanism

`IORING_REGISTER_BUFFERS` registers fixed buffers via `io_sqe_buffer_register()` (`io_uring/rsrc.c`). To represent a buffer efficiently the function tries to detect when all its pages belong to one folio (compound page) and collapse them into a single `bio_vec`.

!!! note
    The check confirms the pages map to the *same* folio but never verifies they are *consecutive*:
    ```c
    for (i = 1; i < nr_pages; i++) {
            if (page_folio(pages[i]) != folio) { folio = NULL; break; }
    }
    ```
    The same physical page can be mapped many times at different virtual addresses, so all "pages" share one folio and the check passes. The buffer is then described by a single `bio_vec` whose `bv_page` points at that one page but whose `bv_len` is set to the full *virtual* length. Subsequent fixed I/O treats `bv_len` bytes starting at `bv_page` as valid — reading or writing physical memory beyond the page.

!!! warning
    Introduced in v6.3-rc1 (commit `57bebf807e2a`), fixed in v6.4-rc1 (commit `776617db78c6`). The primitive is OOB access to *physical* memory, which is unusually powerful.

## Walkthrough

Reproduction (Yousef Sajjadi / anatomic.rip PoC):

1. Create a `memfd` and `fallocate` a single page in it.
2. `mmap` that one page repeatedly with `MAP_FIXED` into consecutive virtual addresses.
3. Register the whole region as a fixed buffer with `IORING_REGISTER_BUFFERS` — the folio check is fooled, so `bvec.bv_len` becomes the virtual span while `bv_page` is one page.
4. `IORING_OP_WRITE_FIXED` writes the buffer to another file → OOB *read* of physical memory; `IORING_OP_READ_FIXED` reads into the buffer → OOB *write* to physical memory.

The published exploit chains this into LPE by leaking a `struct sock` to defeat KASLR, forging a `struct proto` whose `ioctl` points at `call_usermodehelper_exec()`, and invoking it to run a root command.

## Detection

KASAN does not catch the physical OOB directly (the access is via a valid `bio_vec`); the introducing/fixing commits and version range are the reliable indicators. Memfd + repeated `MAP_FIXED` of one page followed by buffer registration is the observable pattern.

## Mitigation

Update to ≥ 6.4-rc1 / backports, where the registration code validates page contiguity. Restricting unprivileged io_uring (`io_uring_disabled`) removes access to the registration path.

## References

- [Conquering the memory through io_uring — Analysis of CVE-2023-2598 (anatomic.rip)](https://anatomic.rip/cve-2023-2598/)
- [io_uring_LPE-CVE-2023-2598 write-up (ysanatomic)](https://github.com/ysanatomic/io_uring_LPE-CVE-2023-2598/blob/main/writeup.md)
- [oss-security — io_uring out-of-bounds access to physical memory](https://seclists.org/oss-sec/2023/q2/132)
