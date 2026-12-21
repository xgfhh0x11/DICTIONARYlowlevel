# SockPuppet (CVE-2019-8605)

> An XNU socket-option use-after-free where `in6_pcbdetach()` fails to clear a freed `ip6_pktopts` pointer, reachable from an app sandbox and convertible into kernel read/write — used to jailbreak iOS 12.4.

## Mechanism

!!! note
    The XNU networking stack attaches per-socket IPv6 packet options
    (`struct ip6_pktopts`) to an inpcb via `inp->in6p_outputopts`. The broken
    invariant: when a socket is torn down, `in6_pcbdetach()` frees the
    `ip6_pktopts` object **but does not null out the field**, leaving a
    dangling pointer in a still-reachable inpcb. Subsequent `getsockopt()` /
    `setsockopt()` calls operate on the freed object — performing limited reads
    and writes both *into* the stale object and *through* pointers dereferenced
    from it. That is a use-after-free of a kernel heap object whose contents an
    attacker can influence by reclaiming the freed slot.

The bug is reachable from a normal application sandbox via ordinary socket
syscalls, making it a powerful local kernel-LPE / jailbreak primitive.

## Walkthrough

High-level, from the Project Zero walkthrough by Ned Williamson:

1. Create an IPv6 socket and install packet options so `in6p_outputopts`
   points at an `ip6_pktopts` allocation.
2. Trigger the detach path so `ip6_pktopts` is freed while `in6p_outputopts`
   still references it (dangling pointer).
3. Reclaim the freed allocation with a controlled object of the same zone size
   (heap grooming / spray).
4. Use crafted `getsockopt`/`setsockopt` operations as read/write windows over
   the reclaimed memory to build, in sequence: an arbitrary read, an arbitrary
   `kfree()`, and a Mach-port address disclosure — bootstrapping a full kernel
   read/write and ultimately a kernel task port.

!!! warning
    Apple's iOS 12.4 release accidentally **reintroduced** the already-patched
    bug, enabling the public "SockPuppet" jailbreak; it was re-fixed in
    12.4.1. The detailed primitive construction is in the public writeup and is
    not reproduced here — this entry is conceptual.

## Detection

- iOS/macOS crash reports (panic logs) referencing `in6_pcbdetach`,
  `ip6_pktopts`, or IPv6 socket-option paths; repeated zone-corruption panics.
- On managed fleets: devices running the vulnerable build (iOS 12.0–12.2, and
  the regressed 12.4) flagged by MDM version policy.
- Anomalous apps issuing dense IPv6 `setsockopt`/`getsockopt` sequences with
  heap-spray-like allocation patterns prior to a privilege anomaly.
- Jailbreak indicators (unexpected `tfp0`/kernel-task-port access, unsigned
  code execution) downstream of the primitive.

## Mitigation

- **Patch**: fixed in iOS/macOS 12.3, regressed in 12.4, re-fixed in 12.4.1 —
  keep devices fully updated; enforce minimum-OS via MDM.
- The structural fix nulls the freed pointer on detach (clear-after-free),
  the standard remedy for dangling-field UAFs.
- Apple's later mitigations (`kalloc_type` zone segregation, PAC, PPL) raise
  the cost of converting such UAFs to kernel R/W on modern devices; see
  [puaf-primitive](puaf-primitive.md) and [kernel-task-port](kernel-task-port.md).

## References

- [Project Zero: SockPuppet — A Walkthrough of a Kernel Exploit for iOS 12.4](https://projectzero.google/2019/12/sockpuppet-walkthrough-of-kernel.html)
- [Project Zero: A survey of recent iOS kernel exploits](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [Apple Security Research: What if we had SockPuppet in iOS 16?](https://security.apple.com/blog/what-if-we-had-sockpuppet-in-ios16/)
