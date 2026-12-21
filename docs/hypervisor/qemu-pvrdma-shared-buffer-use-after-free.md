# QEMU PVRDMA shared-buffer use-after-free (CVE-2022-1050)

> A crafted PVRDMA guest driver executes hardware commands before the Device Shared Region buffer is allocated, so `pvrdma_exec_cmd()` operates on an unbacked/dangling shared buffer — a use-after-free in the host QEMU process.

## Mechanism

!!! note
    PVRDMA hardware commands are dispatched on the host by `pvrdma_exec_cmd()`, which
    reads the request and writes the response through the **Device Shared Region
    (DSR)** buffers (`dsr_info.dsr`). Those shared buffers are established when the
    guest programs the DSR (see the DSR-register init path); command execution is only
    meaningful once they exist.

    The isolation invariant is: **the device must not execute commands until the shared
    buffers backing them have been allocated and remain valid.** The bug is that
    `pvrdma_exec_cmd()` did not confirm the DSR was allocated before use. A guest can
    drive command execution when shared buffers are not yet allocated — on purpose
    (malicious guest) or via a guest/host address-mapping error — so the command path
    dereferences an unbacked or already-freed shared buffer. That is a use-after-free
    in the host process: it can crash QEMU and, with grooming, becomes a more powerful
    host memory-safety primitive. Because it is reached from guest-issued commands and
    runs with host privileges, it crosses the guest→host boundary.

## Walkthrough

High-level, from the public Red Hat advisory and the upstream patch
"hw/pvrdma: Protect against buggy or malicious guest driver". Conceptual only:

1. Guest driver arranges to submit hardware commands **before** the DSR shared buffers
   are properly allocated (or after a mapping error leaves them invalid).
2. Guest triggers command execution; on the host the dispatcher enters
   `pvrdma_exec_cmd()`.
3. `pvrdma_exec_cmd()` proceeds to read the request / write the response via the DSR
   without first checking that `dsr_info->dsr` is allocated.

    ```c
    /* the fix adds exactly this guard at the top of pvrdma_exec_cmd() */
    if (!dsr_info->dsr) {
        /* Buggy or malicious guest driver */
        rdma_error_report(...);
        return -EFAULT;
    }
    ```

4. Without that guard, the command path touches an unbacked / dangling shared buffer —
   a use-after-free that crashes QEMU (availability) and is, in principle, a stepping
   stone to host memory corruption.

The upstream fix adds the `!dsr_info->dsr` check so commands are rejected when the
shared region has not been allocated.

??? example "Observable effect on an unpatched build"
    On a vulnerable build, executing commands before DSR allocation produces a QEMU
    crash, or under AddressSanitizer a heap-use-after-free report rooted in
    `pvrdma_exec_cmd()`.

!!! warning
    Historical, fixed bug (CVE-2022-1050; fixed in the QEMU 7.x / 8.0 line). Only the
    disclosed guard and structure are shown — no offsets, heap-grooming recipe, or
    end-to-end host exploit.

## Detection

- ASan heap-use-after-free reports, or QEMU SIGSEGV, whose backtrace includes
  `pvrdma_exec_cmd` after PVRDMA command traffic from an untrusted guest.
- Host/libvirt logs showing QEMU domain crashes correlated with PVRDMA commands issued
  before / around DSR (re)initialization.
- `rdma_error_report`-style "buggy or malicious guest driver" log lines on patched
  builds indicate a guest attempting commands without an allocated DSR.

## Mitigation

- Apply the upstream fix (QEMU ≥ 7.0 / backported to distro packages) adding the
  `dsr_info->dsr` allocation check to `pvrdma_exec_cmd()`.
- Do not expose the PVRDMA device to untrusted guests — omit it from the device model
  where RDMA is not required, removing this guest→host surface entirely.
- Run QEMU unprivileged under libvirt with SELinux/sVirt and seccomp so a UAF is
  contained to the sandboxed process; use ASan/UAF-aware fuzzing of device command
  paths in CI.

## References

- [Red Hat Bugzilla — CVE-2022-1050: pvrdma use-after-free in pvrdma_exec_cmd()](https://bugzilla.redhat.com/show_bug.cgi?id=2069625)
- [qemu-devel — [PATCH v3] hw/pvrdma: Protect against buggy or malicious guest driver](https://lists.nongnu.org/archive/html/qemu-devel/2022-04/msg00273.html)
- [QEMU commit 31c4b6fb0293 — hw/pvrdma DSR allocation guard](https://gitlab.com/qemu-project/qemu/-/commit/31c4b6fb0293e359f9ef8a61892667e76eea4c99)
- Related: [use-after-free primitive](../primitive/use-after-free.md), [PVRDMA REG_DSRHIGH uninit pointer](qemu-pvrdma-reg-dsrhigh-uninit-pointer.md), [PVRDMA page-table OOB read DoS](qemu-pvrdma-page-table-oob-read-dos.md)
