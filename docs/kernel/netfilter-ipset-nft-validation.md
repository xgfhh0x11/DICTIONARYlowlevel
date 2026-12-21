# netfilter ipset/nft validation (CVE-2024-26808)

> A use-after-free in nf_tables: an `NF_INET_INGRESS` basechain hook bound to a netdevice is **not** torn down on `NETDEV_UNREGISTER`, leaving a dangling `nft_hook->ops.dev` pointer to a freed `net_device` — a leak-and-arbitrary-free primitive for local root.

## Mechanism

!!! note
    nf_tables basechains can attach to a specific network device through an ingress
    hook. Two ingress hook *types* exist: `NF_NETDEV_INGRESS` (classic netdev ingress)
    and `NF_INET_INGRESS`. When a device disappears, the kernel's netdevice notifier
    `nf_tables_netdev_event()` walks chains and removes hooks whose `ops.dev` matches
    the unregistering device — but it only handles the `NF_NETDEV_INGRESS` case. An
    `NF_INET_INGRESS` hook keeps its raw `hook->ops.dev` pointer (set by
    `nft_netdev_hook_alloc()`) to a `net_device` that has now been freed. The broken
    invariant is "no kernel object may outlive the device it points at": the orphaned
    hook gives both an **info-leak** (dumping the chain reads `hook->ops.dev->name`
    from freed memory) and, on chain teardown, an **arbitrary free**
    (`__nf_unregister_net_hook()` operates on the stale pointer). The CVE-2024-26808
    fix makes the unregister path handle `NF_INET_INGRESS` so the hook is removed too.

## Walkthrough

The path is reachable from an unprivileged user+net namespace (`CAP_NET_ADMIN` in the
new netns). The Google kernelCTF exploit builds the dangling hook, then leaks and
reclaims:

```c
unshare(CLONE_NEWUSER | CLONE_NEWNET);

/* 1. create a victim netdevice */
rt_newlink(nl_route, "UAF_DEVICE", 1337);

/* 2. NF_INET_INGRESS basechain bound to it (NOT cleaned on unregister) */
create_chain(nl_nf, NFPROTO_INET, "table", "chain",
             NF_INET_INGRESS, /*prio*/10, "UAF_DEVICE");

/* 3. delete the device -> net_device freed, hook->ops.dev dangles */
rt_dellink(nl_route, 1337);
```

The freed `net_device` lives in `kmalloc-cg-4k`. From here:

??? example "kernelCTF leak + arbitrary-free chain"
    - **Leak:** dump the basechain hook; `nft_dump_basechain_hook()` reads the freed
      `dev->name`, disclosing the first 8 bytes of whatever now occupies the slot.
    - **Reclaim for pointer leak:** spray `packet_fanout` objects (`kmalloc-4k`) into
      the freed slot; their first 8 bytes hold a `struct net *`, leaking a kernel
      address.
    - **Arbitrary free:** reclaim the slot with `msg_msg` (`kmalloc-cg-192`); when the
      fake chain unregisters, `__nf_unregister_net_hook()` →
      `nf_hook_entries_free()` runs on attacker-controlled data.
    - **Privesc:** convert the free into a `pipe_buffer`/`msg_msgseg` overlap, then
      `vmsplice()`-style page control to overwrite `core_pattern`; a crafted crash
      runs the attacker's `core_pattern` command as root.

A minimal trigger (steps 1–3 then a chain dump) yields a KASAN `use-after-free Read`
in `nft_dump_basechain_hook`.

## Detection

- KASAN `use-after-free` in `nft_dump_basechain_hook` /
  `nf_tables_netdev_event` / `__nf_unregister_net_hook`.
- Behavioral: creating an `NF_INET_INGRESS` basechain bound to a device that is then
  immediately deleted, from inside an unprivileged user namespace, is anomalous.

## Mitigation

- Fixed in mainline (commit handling `NETDEV_UNREGISTER` for inet/ingress basechains)
  and backported by distros (e.g. RHSA-2024:5256/5257).
- Set `kernel.unprivileged_userns_clone=0` to cut the unprivileged `CAP_NET_ADMIN`
  path; restrict nf_tables to trusted contexts.

## References

- [google/security-research — CVE-2024-26808 kernelCTF exploit writeup](https://github.com/google/security-research/blob/master/pocs/linux/kernelctf/CVE-2024-26808_cos/docs/exploit.md)
- [Red Hat — RHSA-2024:5257 (CVE-2024-26808)](https://access.redhat.com/errata/RHSA-2024:5257)
