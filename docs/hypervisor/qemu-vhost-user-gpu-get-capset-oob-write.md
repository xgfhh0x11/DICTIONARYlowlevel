# QEMU vhost-user-gpu GET_CAPSET OOB write (CVE-2021-3546)

> The vhost-user-gpu backend writes capability data past a response buffer when handling `VIRTIO_GPU_CMD_GET_CAPSET` for a capset whose max size is 0.

## Mechanism

!!! note "Why the boundary breaks"
    In `virgl_cmd_get_capset()` (`contrib/vhost-user-gpu/virgl.c`) the response
    buffer is sized from `virgl_renderer_get_cap_set()`. The crossed invariant:
    *the fill size must be <= the allocated buffer size*. When the queried capset
    id returns `max_size == 0` (invalid/unsupported), the code still calls
    `virgl_renderer_fill_caps()`, which writes capability data past the
    zero-sized allocation (NVD: CWE-787 OOB write) in the separate
    `vhost-user-gpu` helper process.

## Walkthrough

Conceptual, from the public fix.

1. Host runs with `vhost-user-gpu` and virgl/3D acceleration enabled.
2. Guest issues `VIRTIO_GPU_CMD_GET_CAPSET` for a capset id whose `max_size` is 0.
3. The handler allocates a zero/undersized buffer and fills caps past it → OOB
   write in the helper process:

   ```c
   /* fixed shape */
   if (max_size == 0) { cmd->error = VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER; return; }
   ```

## Detection

- **Host-side:** `vhost-user-gpu` helper crash during guest 3D activity;
  ASan/heap-guard flags the OOB in `virgl_cmd_get_capset`.
- **Behavioral:** GET_CAPSET requests for unsupported capset ids are anomalous.

## Mitigation

- **Patch:** Apply commit `9f22893a` which rejects `max_size == 0` with
  `VIRTIO_GPU_RESP_ERR_INVALID_PARAMETER` before allocating/filling; fixed after
  QEMU 6.0.
- **Configuration workaround:** Disable virgl/3D acceleration on the
  vhost-user-gpu backend for untrusted guests.

## References

- [GitLab commit 9f22893a — get_capset bounds fix](https://gitlab.com/qemu-project/qemu/-/commit/9f22893a)
- [Red Hat Bugzilla 1958978 — CVE-2021-3546](https://bugzilla.redhat.com/show_bug.cgi?id=1958978)
