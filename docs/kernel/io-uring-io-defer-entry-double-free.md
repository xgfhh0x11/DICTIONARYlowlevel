# io_uring io_defer_entry double free (CVE-2023-21400)

> Conceptual catalogue of CVE-2023-21400, an improper-locking double free of the io_uring `io_defer_entry` object, exploited for local privilege escalation on Android.

## Mechanism

!!! note "Root cause"
    Per NVD: "In multiple functions of io_uring.c, there is a possible kernel
    memory corruption due to improper locking" (CWE-667). The Red Hat tracker
    pins it to a **double free of the `io_defer_entry` object**; the locking
    defect involves rings using **IOPOLL**.

The boundary is crossed because a double free yields two references to one
freed allocation — the classic seed for cross-cache / page-level corruption.

## Walkthrough

High-level (NVD, Red Hat tracker):

1. Create an io_uring ring using IOPOLL with deferred (drain) operations.
2. Trigger the locking flaw so the `io_defer_entry` allocation is freed twice.
3. Use the double free as a page-level / cross-cache corruption seed.
   Researchers reported exploiting it with the **Dirty Pagetable** technique to
   bypass mitigations on a fully-updated Pixel 7 and achieve LPE (see
   `cross-cache-attack`, `dirty-pagetable-page-table-data-only-attack`).

## Detection

- Unprivileged/local processes creating io_uring rings with IOPOLL plus
  deferred (drain) operations — atypical for most apps.
- Kernel double-free / KASAN "double-free or invalid-free" reports in io_uring
  paths; slab corruption oopses.
- On Android/mobile fleets, io_uring usage by untrusted apps is itself a strong
  anomaly.

## Mitigation

- Apply the July 2023 Android Security Bulletin (2023-07-01) fix; stable fix
  commit `fb348857e7b67eefe365052f1423427b66dedbf3` (linux-5.15.y).
- Restrict or disable io_uring for untrusted workloads.
- CVSS 3.1 6.7 (Medium), `AV:L/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H`.

## References

- [NVD — CVE-2023-21400](https://nvd.nist.gov/vuln/detail/CVE-2023-21400)
- [Red Hat Bugzilla — CVE-2023-21400 io_defer_entry double free](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2023-21400)
