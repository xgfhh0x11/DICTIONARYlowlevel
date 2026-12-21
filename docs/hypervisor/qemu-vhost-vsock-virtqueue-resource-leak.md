# QEMU vhost-vsock virtqueue resource leak (CVE-2022-26354)

> An error path in vhost-vsock frees an invalid virtqueue element without detaching it first, leaking resources and leaving device state inconsistent.

## Mechanism

!!! note "Why the boundary breaks"
    In `vhost_vsock_common_send_transport_reset()`
    (`hw/virtio/vhost-vsock-common.c`) a popped virtqueue element stays
    "in-flight" until it is pushed back or explicitly detached. The crossed
    invariant: *a popped element must be detached (`virtqueue_detach_element()`)
    before it is freed*. The error/invalid-element path instead called
    `g_free(elem)` directly, so the virtqueue's in-use counter and mapped
    descriptor references were never reconciled (NVD: CWE-772 missing resource
    release). Repeated triggering accumulates leaks and corrupts device state.

## Walkthrough

Conceptual, from the public fix.

1. Host runs with a `vhost-vsock` device.
2. A transport-reset event pops the event virtqueue and hits an
   error/invalid-element condition.
3. The element is freed without `virtqueue_detach_element()`, leaking it; repeat
   to accumulate. Requires local privileged guest access (AV:L/PR:H).

## Detection

- **Host-side:** Growing QEMU memory and virtqueue inconsistencies during
  vsock activity; descriptor-leak warnings.
- **Behavioral:** Repeated transport-reset / invalid-element conditions on the
  vsock event queue are anomalous.

## Mitigation

- **Patch:** Apply commit `8d1b247f3748ac4078524130c6d7ae42b6140aaf`, which calls
  `virtqueue_detach_element(vq, elem, 0)` before freeing. Affects QEMU <= 6.2.0;
  fixed after 6.2.0 (e.g. RHSA-2022:5821).
- **Configuration workaround:** Avoid exposing `vhost-vsock` to untrusted guests
  when not required.

## References

- [NVD — CVE-2022-26354](https://nvd.nist.gov/vuln/detail/CVE-2022-26354)
- [GitLab commit 8d1b247f — detach element before free](https://gitlab.com/qemu-project/qemu/-/commit/8d1b247f3748ac4078524130c6d7ae42b6140aaf)
