# QEMU virtio_crypto_sym_op_helper heap overflow (src_len/dst_len)

> CVE-2023-3180: QEMU's virtio-crypto symmetric request handler never checked that source and destination lengths matched, so a guest could mismatch `src_len`/`dst_len` and overflow a host heap buffer.

## Mechanism

!!! note
    For a symmetric cipher operation the ciphertext length must equal the
    plaintext length: one input block maps to one output block. QEMU's
    virtio-crypto device builds an `op_info` for each symmetric request from
    guest-supplied `src_len` (source data) and `dst_len` (destination/result),
    then allocates and copies based on those lengths. `virtio_crypto_sym_op_helper()`
    performed **no check that `src_len == dst_len`** (nor a sane combined
    bound). A guest could therefore declare a small allocation but drive a copy
    sized by the other field — or vice versa — writing past the host buffer.
    The boundary is crossed because the guest fully controls both length fields
    that size and bound the host's `g_malloc`/`memcpy` of cipher data.

## Walkthrough

Conceptual, already-patched path (public material: Red Hat Bugzilla 2222424,
fix commit `9d38a843`).

1. **Request:** guest submits a virtio-crypto symmetric (cipher) request via
   `virtio_crypto_handle_sym_req`, supplying separate `src_len` and `dst_len`
   in the request header.
2. **No invariant:** `virtio_crypto_sym_op_helper()` computes a combined
   `max_len` from the guest lengths and populates `op_info` without enforcing
   `src_len == dst_len`.
3. **Mismatch:** by making `src_len != dst_len`, the host's buffer sized from
   one length is written with data bounded by the other, overflowing the
   host-side allocation (or leaking adjacent memory).
4. **Impact:** out-of-bounds write in the QEMU process heap → denial of service
   and potentially host code execution (CVSS 6.5, "important").

The fix rejects mismatched lengths before any allocation/copy:

```c
if (unlikely(src_len != dst_len)) {
    virtio_error(vdev, "sym request src len is different from dst len");
    return NULL;
}
```

!!! warning
    The bug was introduced back in v2.8.0-rc0 and only fixed in QEMU 8.1.0
    (backport v8.0.4). Distro packages lag; confirm the
    `src_len != dst_len` guard is present, not just a version number.

## Detection

- **Host/sandbox:** run QEMU under ASan; a crafted mismatched request triggers
  a heap-buffer-overflow report inside `hw/virtio/virtio-crypto.c`.
- A device-model monitor can flag virtio-crypto symmetric requests where
  `src_len != dst_len`, which is never legitimate for a symmetric cipher.
- Correlate QEMU aborts/`virtio_error` device-broken events with guest crypto
  activity.

## Mitigation

- **Patch:** apply commit `9d38a843` (master) / `49f1e02b` (v8.0.4); upgrade to
  QEMU ≥ 8.1.0.
- **Attack surface reduction:** do not attach `virtio-crypto` to untrusted
  guests unless required.
- **Defense in depth:** confine QEMU (seccomp `-sandbox on`, SELinux/AppArmor
  `svirt`) so a host-side overflow is contained.

## References

- [NVD — CVE-2023-3180](https://nvd.nist.gov/vuln/detail/CVE-2023-3180)
- [QEMU fix commit 9d38a843 — virtio-crypto: verify src&dst buffer length for sym request](https://gitlab.com/qemu-project/qemu/-/commit/9d38a8434721a6479fe03fb5afb150ca793d3980)
- [Debian security tracker — CVE-2023-3180](https://security-tracker.debian.org/tracker/CVE-2023-3180)
- [SUSE — CVE-2023-3180](https://www.suse.com/security/cve/CVE-2023-3180.html)
