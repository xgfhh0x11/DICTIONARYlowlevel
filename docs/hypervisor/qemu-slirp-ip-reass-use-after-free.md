# QEMU SLIRP ip_reass use-after-free (CVE-2019-15890)

> A crafted fragmented IPv4 packet over SLIRP drives a use-after-free in libslirp's IP reassembly drop path, which frees an mbuf before dequeuing it.

## Mechanism

!!! note "Why the boundary breaks"
    In the drop path of `ip_reass()` (`slirp/src/ip_input.c`, libslirp 4.0.0) the
    mbuf backing a queued fragment was freed (`m_free(dtom(...))`) **before**
    dequeuing it (`ip_deq()`). The subsequent dequeue then dereferenced
    `q->ipf_prev` into freed — possibly reallocated — memory. The crossed
    invariant: *an object must be unlinked from all lists before its backing
    memory is released* (NVD: CWE-416). This is the sibling follow-up to the
    CVE-2019-14378 heap overflow and shares the same fragment-reassembly surface.

## Walkthrough

Conceptual, from the public advisory and fix.

1. Guest uses SLIRP user-mode networking.
2. Guest sends crafted fragmented IPv4 packets that drive `ip_reass()` into the
   drop/free path.
3. The mbuf is freed before `ip_deq()` unlinks it → dangling pointer use (DoS,
   read of attacker-influenceable reused memory).

## Detection

- **Host-side:** QEMU crash during guest fragmented-IPv4 traffic; ASan flags the
  use-after-free in `ip_reass`.
- **Network telemetry:** Anomalous IPv4 fragmentation patterns from a guest.

## Mitigation

- **Patch:** Fixed in libslirp > 4.0.0 by commit
  `c59279437eda91841b9d26079c70b8a540d41204` ("ip_reass: Fix use after free"),
  which saves `prev` and calls `ip_deq(prev)` before `m_free(...)`.
- **Configuration workaround:** Prefer a tap/bridge backend over SLIRP for
  untrusted guests, or disable user-mode networking when not needed.

## References

- [NVD — CVE-2019-15890](https://nvd.nist.gov/vuln/detail/CVE-2019-15890)
- [qemu-devel — ip_reass UAF patch](https://lists.nongnu.org/archive/html/qemu-devel/2019-10/msg00498.html)
