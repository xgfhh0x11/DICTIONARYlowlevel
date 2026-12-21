# QEMU vhost-user-gpu memory leaks (CVE-2021-3544)

> Several host-memory leaks in the vhost-user-gpu backend let a guest drive resource lifecycles that never free backing/iov state, exhausting host memory.

## Mechanism

!!! note "Why the boundary breaks"
    Across `vhost-user-gpu.c` and `virgl.c` (resource attach/unref/destroy paths)
    the backend fails to free resources at the end of their lifetime. The crossed
    invariant: *each allocated backing / iov must be freed exactly once before its
    owner is replaced or destroyed* (NVD: CWE-401 memory leak). Re-attaching a
    backing overwrites the old `iov` pointer without freeing it; unref/destroy
    drop resources whose `iov` was never released. Because the guest controls how
    often these lifecycles run, the leak is unbounded → host DoS.

## Walkthrough

Conceptual, from the public fix series.

1. Host runs with `vhost-user-gpu`.
2. Guest repeatedly drives resource lifecycles, e.g. create_2d -> attach_backing
   -> unref, or attach_backing onto an already-backed resource.
3. Each cycle leaks the previous `iov`/backing; sustained activity exhausts host
   memory.

## Detection

- **Host-side:** Steadily growing RSS of the `vhost-user-gpu` helper correlated
  with guest GPU activity; OOM-killer events.
- **Behavioral:** High-rate resource attach/unref churn from a guest is anomalous.

## Mitigation

- **Patch:** Apply the upstream fix series (commits `86dd8fac`, `b9f79858`,
  `b7afebcf`, `f6091d86`, `63736af5`). Representative `b9f79858` rejects an
  attach when `res->iov` is already set; the others add the missing frees. Fixed
  after QEMU 6.0.
- **Configuration workaround:** Disable virgl/3D acceleration on vhost-user-gpu
  for untrusted guests; apply per-VM memory limits/cgroups.

## References

- [GitLab commit b9f79858 — reject re-attach of backed resource](https://gitlab.com/qemu-project/qemu/-/commit/b9f79858)
- [Red Hat Bugzilla 1958935 — CVE-2021-3544](https://bugzilla.redhat.com/show_bug.cgi?id=1958935)
