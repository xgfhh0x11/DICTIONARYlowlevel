# QEMU vhost-user-gpu uninit-memory leak (CVE-2021-3545)

> The vhost-user-gpu backend returns a partially-initialized response for `GET_CAPSET_INFO`, disclosing leftover host stack bytes to the guest.

## Mechanism

!!! note "Why the boundary breaks"
    In `virgl_cmd_get_capset_info()` (`contrib/vhost-user-gpu/virgl.c`) a stack
    response structure (`resp`) is only partially populated before being returned
    to the guest. The crossed invariant: *every byte of a response sent to the
    guest must be explicitly initialized* (NVD: CWE-200 / CWE-457 uninitialized
    read). Padding and unset fields retain stale host stack bytes, so the guest
    reads back leftover host memory — an information leak useful for defeating
    host ASLR or extracting secrets.

## Walkthrough

Conceptual, from the public fix.

1. Host runs with `vhost-user-gpu` and virgl enabled.
2. Guest issues `VIRTIO_GPU_CMD_GET_CAPSET_INFO`.
3. The handler returns a partially-initialized `resp`; the guest reads stale host
   stack bytes:

   ```c
   /* fixed shape */
   memset(&resp, 0, sizeof(resp));   /* zero before populating */
   ```

## Detection

- **Host-side:** Hard to observe directly; ASan/MSan (uninitialized-read
  detection) flags it in `virgl_cmd_get_capset_info` during fuzzing/testing.
- **Behavioral:** GET_CAPSET_INFO traffic itself is normal — detection relies on
  patch state rather than runtime signals.

## Mitigation

- **Patch:** Apply commit `121841b2`, which adds
  `memset(&resp, 0, sizeof(resp))` before populating; fixed after QEMU 6.0.
- **Configuration workaround:** Disable virgl/3D acceleration on vhost-user-gpu
  for untrusted guests.

## References

- [GitLab commit 121841b2 — memset capset_info response](https://gitlab.com/qemu-project/qemu/-/commit/121841b2)
- [Red Hat Bugzilla 1958955 — CVE-2021-3545](https://bugzilla.redhat.com/show_bug.cgi?id=1958955)
