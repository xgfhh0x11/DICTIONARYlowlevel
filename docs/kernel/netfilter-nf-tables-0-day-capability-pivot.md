# netfilter nf_tables 0-day capability pivot (CVE-2024-41010)

> A use-after-free in the net/sched `tcx` ingress/clsact path (CVE-2024-41010): a shared traffic-control block lets a `tcx_entry` be released too early, and the disclosing exploit ("Unleashing a 0day: Pivoting Capabilities") chains it by *pivoting Linux capabilities* to conquer the kernel from an unprivileged start.

!!! warning
    The wave title labels this "nf_tables," but the verified CVE-2024-41010 record
    describes a **net/sched `tcx` (ingress/clsact)** use-after-free, not nf_tables.
    The "capability pivot" refers to Pedro Pinto's exploitation technique in the
    *Unleashing a 0day* talk associated with this CVE. This note documents the
    confirmed `tcx_entry` bug and the capability-pivoting idea; treat any nf_tables
    framing as an alias, not the root cause.

## Mechanism

!!! note
    `tcx` is the modern ingress/egress hook layer for traffic control. An ingress or
    `clsact` qdisc references a per-attachment `tcx_entry`, and a `miniq` (mini
    qdisc) tracks whether that entry is active. Multiple qdiscs can point at the same
    *shared* tc block. The lifecycle invariant — "the `tcx_entry` must stay alive
    while any qdisc still references it" — is enforced only by a boolean
    `miniq_active`, which cannot count multiple sharers. So when an active old-style
    ingress/`clsact` qdisc with a **shared tc block** is replaced by another
    ingress/`clsact` instance, the `tcx_entry` is released too early while still
    referenced: a use-after-free. The fix converts `miniq_active` from a boolean into
    a **reference counter** (guarded by the `rtnl` mutex) so the entry is freed only
    when the last sharer drops it.

    "Capability pivoting" is the *exploitation* layer: rather than jumping straight to
    root, the exploit first uses the UAF to grant itself additional Linux
    capabilities, then leverages those (e.g. `CAP_NET_ADMIN`/`CAP_SYS_ADMIN`-gated
    surfaces) to escalate further — pivoting through the capability model to reach
    full kernel control.

## Walkthrough

The bug is reachable from an unprivileged user+net namespace that grants
`CAP_NET_ADMIN` over the new netns:

```c
unshare(CLONE_NEWUSER | CLONE_NEWNET);   /* CAP_NET_ADMIN in new netns */
```

Conceptually, the trigger sets up a shared tc block, attaches an ingress/`clsact`
qdisc, then **replaces** it so the early-released `tcx_entry` is dereferenced:

```sh
# attach clsact/ingress using a *shared* tc block, then replace it
tc qdisc add dev lo clsact
# ... share the block across attachments, then replace the active instance
tc qdisc replace dev lo clsact
```

Because the precise weaponized replace sequence and offsets are detailed only in the
author's talk, the reproducible, public part is the conceptual path above plus the
crash signature: replacing a shared-block ingress/`clsact` qdisc while another
references the same `tcx_entry` produces a KASAN `use-after-free` in the tcx/miniq
fast path. The full capability-pivot chain is documented in Pedro Pinto's slides and
recording.

## Detection

- KASAN `use-after-free` in the `tcx`/`miniq` ingress fast path after a `tc qdisc
  replace` on a shared tc block.
- Behavioral: an unprivileged process creating ingress/`clsact` qdiscs that share a
  tc block and then replacing the active instance is anomalous; monitor
  `tc qdisc add/replace clsact` from inside user namespaces.

## Mitigation

- Fixed by converting `miniq_active` to a refcount under `rtnl`
  (commits `230bb13650b0f186f540500fd5f5f7096a822a2a`,
  `f61ecf1bd5b562ebfd7d430ccb31619857e80857`,
  `1cb6f0bae50441f4b4b32a28315853b279c7404e`).
- Restrict unprivileged namespaces (`kernel.unprivileged_userns_clone=0`) to remove
  the unprivileged `CAP_NET_ADMIN` path to the tc/qdisc surface.

## References

- [NVD — CVE-2024-41010 Detail](https://nvd.nist.gov/vuln/detail/CVE-2024-41010)
- [SUSE Security — CVE-2024-41010](https://www.suse.com/security/cve/CVE-2024-41010.html)
- [xairy/linux-kernel-exploitation — "Unleashing a 0day: Pivoting Capabilities and Conquering the Linux Kernel" (Pedro Pinto), CVE-2024-41010](https://github.com/xairy/linux-kernel-exploitation)
