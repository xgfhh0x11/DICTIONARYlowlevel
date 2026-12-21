# net/sched sch_hfsc UAF (CVE-2023-4623)

> A use-after-free in the HFSC qdisc: when a class with a link-sharing curve is created under a parent that has none, `init_vf()` inserts the parent into the vt-tree but `update_vf()` never removes it, leaving a dangling pointer — an unprivileged local privilege-escalation bug.

## Mechanism

!!! note
    HFSC (Hierarchical Fair Service Curve) tracks classes that have a *link-sharing*
    service curve (the `HFSC_FSC` flag) in a per-parent "virtual-time tree" (vt-tree)
    so the scheduler can pick the next class to service. The lifecycle invariant is
    **symmetry**: every `vttree_insert()` of a class into its parent's vt-tree must be
    balanced by a `vttree_remove()` when the class deactivates. The bug breaks that
    symmetry. If a class **with** a link-sharing curve (`HFSC_FSC` set) is attached to
    a **parent that has no link-sharing curve**, `init_vf()` still calls
    `vttree_insert()` on the parent, but the corresponding `vttree_remove()` is
    **skipped in `update_vf()`** because the removal path is gated on the parent's
    curve flags. The parent's vt-tree therefore keeps a pointer to a class that can be
    freed, yielding a dangling reference and a use-after-free when the scheduler later
    walks the tree.

## Walkthrough

The HFSC qdisc is configurable from within an unprivileged user+net namespace
(`CAP_NET_ADMIN` over that netns), so no real privileges are needed:

```c
unshare(CLONE_NEWUSER | CLONE_NEWNET);   /* CAP_NET_ADMIN in new netns */
```

Build the asymmetric hierarchy: a root/parent HFSC class **without** a link-sharing
(`ls`/`sc`) curve, then a child class **with** one. `tc` exposes the service-curve
knobs directly:

```sh
# root HFSC qdisc
tc qdisc add dev lo root handle 1: hfsc default 1
# parent class with NO link-sharing curve (e.g. only upper-limit / real-time)
tc class add dev lo parent 1: classid 1:1 hfsc ul rate 100mbit
# child class WITH a link-sharing curve under the curve-less parent
tc class add dev lo parent 1:1 classid 1:2 hfsc ls rate 50mbit
```

Activating/deactivating the child (passing traffic through it, or deleting it)
drives `init_vf()`/`update_vf()`; the missing `vttree_remove()` leaves the freed
child reachable from `1:1`'s vt-tree. A subsequent scheduler pass or teardown
dereferences the dangling node, producing a UAF that a heap spray can convert into
control of a function pointer and ultimately root.

A minimal trigger yields a KASAN `use-after-free` splat inside the HFSC vt-tree
walk (`hfsc_dequeue` / `vttree`-related code).

## Detection

- KASAN reports `use-after-free Read/Write` in HFSC vt-tree functions
  (`init_vf`/`update_vf`/`vttree_*`).
- Creation of an HFSC class hierarchy where a child carries `ls`/`sc` (link-sharing)
  while its parent does not — an unusual configuration — is the behavioral signature,
  especially from inside an unprivileged user namespace.

## Mitigation

- Fixed by commit `b3d26c5702c7d6c45456326e56d2ccf3f103e60f`, which adds the missing
  validation/removal so inner classes are handled correctly.
- Restrict unprivileged namespaces (`kernel.unprivileged_userns_clone=0`) to remove
  the unprivileged path to `CAP_NET_ADMIN`, and disable `CONFIG_NET_SCH_HFSC` where
  HFSC is unused.

## References

- [Ubuntu Security — CVE-2023-4623](https://ubuntu.com/security/CVE-2023-4623)
- [Amazon Linux Security — CVE-2023-4623](https://explore.alas.aws.amazon.com/CVE-2023-4623.html)
- [Red Hat — CVE-2023-4623: net/sched sch_hfsc UAF](https://www.rapid7.com/db/vulnerabilities/redhat_linux-cve-2023-4623/)
