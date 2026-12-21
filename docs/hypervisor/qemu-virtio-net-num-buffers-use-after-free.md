# QEMU virtio-net num_buffers use-after-free (CVE-2021-3748)

> When a virtio-net receive buffer lives in a non-direct-access region, QEMU wrote the `num_buffers` header field *after* the virtqueue element had already been unmapped, dereferencing freed/stale host memory — a guest-to-host use-after-free.

## Mechanism

!!! note "Why the boundary breaks"
    The virtio-net receive path (`virtio_net_receive_rcu` in
    `hw/net/virtio-net.c`) builds a merged-RX-buffer header whose
    `num_buffers` field is only known once the whole frame has been spread
    across however many descriptors it required. QEMU therefore writes
    `num_buffers` back into the header *last*. To write into a guest buffer the
    model first maps the guest physical address into the host
    (`address_space_map`). For buffers in a **non-direct-access** region (where
    the mapping returns a bounce buffer rather than a direct host pointer), the
    code unmapped the virtqueue element — releasing or invalidating that host
    pointer — and only *then* stored `num_buffers` through the now-stale
    reference. That is a classic **use-after-free** (CWE-416): the violated
    invariant is that **a host pointer derived from a guest buffer must remain
    valid for the entire duration of every write through it; ordering of
    unmap-before-final-write breaks that lifetime**. A guest that arranges its
    RX buffers to land in the non-direct region triggers the stale write,
    crashing QEMU or — if the freed region is reclaimed and groomed — enabling
    host-side memory corruption with QEMU privileges. This is structurally
    similar to [qemu-virtio-net-descriptor-use-after-free.md](qemu-virtio-net-descriptor-use-after-free.md);
    its botched fix in turn caused the leak in
    [qemu-virtio-net-error-path-memory-leak.md](qemu-virtio-net-error-path-memory-leak.md).

## Walkthrough

Conceptual reconstruction from the public advisory and upstream fix; logical
steps only.

1. A malicious guest configures virtio-net with merged RX buffers and arranges a
   receive buffer whose guest physical address maps through QEMU's
   **non-direct-access** (bounce-buffer) path.
2. QEMU spreads an incoming frame across descriptors, then unmaps the element to
   flush the bounce buffer back to guest memory.
3. The code subsequently writes the computed `num_buffers` count back through the
   header pointer — but that pointer was tied to the just-unmapped element, so
   the store lands on freed/stale host memory: use-after-free.

??? example "Conceptual ordering fix"
    The fix reorders so the header value is committed while the mapping is still
    live (capture/compute before unmap, write before release):

    ```c
    /* compute num_buffers BEFORE the element is unmapped, */
    /* and commit the header while the mapping is still valid */
    ```

    > "A use-after-free vulnerability was found in the virtio-net device of
    > QEMU ... due to num_buffers being set after the virtqueue elem has been
    > unmapped." — NVD CVE-2021-3748

## Detection

- **QEMU crash signature:** A SIGSEGV or ASan use-after-free report inside the
  virtio-net receive path immediately after RX activity from a guest is the
  primary signal; core dumps show a fault writing a small header field.
- **Sanitizer builds:** AddressSanitizer flags the heap-use-after-free directly
  on a debug QEMU, naming `virtio_net_receive_rcu`.
- **Telemetry:** A guest steering RX buffers into the bounce-buffer path
  unusually often is anomalous; device-model tracing on the receive/unmap
  sequence can surface it.

## Mitigation

- **Patch:** Apply the upstream QEMU fix (merged for 6.2.0-rc0) that orders the
  `num_buffers` write before the element is unmapped, and vendor backports.
- **Beware regressions:** The original fix introduced
  [CVE-2022-26353](qemu-virtio-net-error-path-memory-leak.md); ensure the
  follow-up error-path fix is also present.
- **Sandboxing:** Run QEMU with `-sandbox on` (seccomp) and svirt/AppArmor so a
  successful corruption is confined to a low-privilege QEMU domain.
- **Hardening:** Build QEMU with modern allocator hardening and ASan in CI to
  catch lifetime errors in DMA-mapping device paths.

## References

- [NVD — CVE-2021-3748](https://nvd.nist.gov/vuln/detail/CVE-2021-3748)
- [Red Hat Bugzilla (CVE-2021-3748)](https://bugzilla.redhat.com/show_bug.cgi?id=1999141)
- [QEMU commit abe300d9 — follow-up error-path fix referencing CVE-2021-3748](https://gitlab.com/qemu-project/qemu/-/commit/abe300d9d894f7138e1af7c8e9c88c04bfe98b37)
