# io_uring IORING_OP_PROVIDE_BUFFERS OOB (CVE-2023-2598)

> Conceptual catalogue of CVE-2023-2598, an io_uring fixed-buffer registration flaw whose faulty huge-page assumption grants out-of-bounds access to physical memory.

## Mechanism

!!! note "Root cause"
    `io_sqe_buffer_register()` (`io_uring/rsrc.c`) gained a huge-page
    optimisation that assumed pages in the same *folio* are physically
    consecutive. It checked only same-folio, **not physical contiguity** — so the
    same physical page mapped repeatedly at the same offset passes the check, and
    the resulting `bio_vec` is given a user-controlled length spanning far beyond
    the single physical page it legitimately covers (CWE-787). Introduced in
    6.3-rc1 by commit `57bebf807e2a`.

The boundary crossed is physical-memory isolation: a fixed buffer can be made to
read/write physical pages outside the intended mapping.

## Walkthrough

High-level (oss-sec disclosure, "Conquering the memory through io_uring"):

1. Create a `memfd` / single physical page.
2. `mmap` it with `MAP_FIXED` repeatedly across consecutive virtual addresses.
3. Register the region as a fixed buffer (`IORING_REGISTER_BUFFERS`); the faulty
   folio check treats it as one large compound buffer.
4. Use `IORING_OP_READ_FIXED` / `IORING_OP_WRITE_FIXED` to access physical
   memory beyond the single page; leak kernel pointers, defeat KASLR, overwrite
   a function pointer → LPE (see `io-uring-fixed-buffer-oob-physical-memory-access`).

## Detection

- Processes registering io_uring fixed buffers built from a single page
  `MAP_FIXED`-mapped many times over — a highly unusual mapping pattern.
- `memfd_create` combined with fixed-buffer registration by unprivileged
  processes.
- KASAN OOB reports in `io_sqe_buffer_register` / rsrc.c.

## Mitigation

- Fix commit `776617db78c6` ("io_uring/rsrc: check for nonconsecutive pages")
  in 6.4-rc1; backport `14ad317320c7c` for 6.3.2-rc1. The fix validates real
  physical contiguity.
- Disable / restrict io_uring for untrusted workloads.
- CVSS 3.1 7.8 (High), `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`.

## References

- [NVD — CVE-2023-2598](https://nvd.nist.gov/vuln/detail/CVE-2023-2598)
- [oss-sec: Linux kernel io_uring OOB access to physical memory](https://seclists.org/oss-sec/2023/q2/132)
- [Conquering the memory through io_uring — Analysis of CVE-2023-2598 (anatomic.rip)](https://anatomic.rip/cve-2023-2598/)
