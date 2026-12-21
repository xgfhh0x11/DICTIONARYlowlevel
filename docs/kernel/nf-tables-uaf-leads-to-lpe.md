# nf_tables UAF leads to LPE (CVE-2024-26808/26925)

> Two 2024 netfilter use-after-free bugs: a stale `net_device` pointer left in an inet/ingress basechain hook (CVE-2024-26808), and a `commit_mutex` released inside the GC sequence critical section so the async GC worker double-frees set elements (CVE-2024-26925) — both reachable with CAP_NET_ADMIN and exploitable to root.

## Mechanism

!!! note "Two lifetime invariants, two breaks"
    Both bugs are object-lifetime failures in nf_tables, but in different subsystems.

    **CVE-2024-26808 — stale device hook.** A netdev-attached base chain stores a *raw pointer* to a `struct net_device` inside its hook (`nft_netdev_hook_alloc()` keeps `ops.dev`). When a device is unregistered, `nf_tables_netdev_event()` is supposed to tear down every hook referencing it. It handled `NF_NETDEV_INGRESS` chains but **not** `NF_INET_INGRESS` chains, so an inet/ingress basechain kept a dangling `net_device *` after the device was freed. The invariant *"a hook never outlives the device it points at"* is violated.

    **CVE-2024-26925 — GC sequence under a dropped lock.** Asynchronous set garbage collection is lockless: it samples `nft_net->gc_seq` at the start (`nft_gc_seq_begin`) and revalidates it at the end (`nft_gc_seq_end` / `nft_trans_gc_work_done`) to detect a concurrent transaction. This only works if **`commit_mutex` is held for the whole `gc_seq_begin..gc_seq_end` window.** `nf_tables_abort()` on the autoload path called `nf_tables_module_autoload()`, which *dropped* `commit_mutex` mid-window to load modules from userspace. A GC worker on another CPU could then collect already-handled elements within the same `gc_seq` epoch and pass the staleness check, producing a **double free**.

## Walkthrough

Both are driven entirely over netlink (`NFNL_SUBSYS_NFTABLES`) with `CAP_NET_ADMIN`, reachable from an unprivileged user via `unshare -Urn`.

CVE-2024-26808 (use-after-free of a freed `net_device`):

1. Create a netdev-family base chain with hook type `ingress` bound to a device (`NFT_MSG_NEWCHAIN`, `NFTA_HOOK_DEV`) on an **inet/ingress** basechain.
2. Delete/unregister the underlying device (`rtnl_dellink`). The INET-ingress hook is *not* cleaned up, so `ops.dev` dangles.
3. Reclaim the freed `net_device` slab with a controlled object (heap spray).
4. **Leak:** dump the chain — `nft_dump_basechain_hook()` does `nla_put_string(skb, NFTA_DEVICE_NAME, hook->ops.dev->name)`, reading reclaimed memory back to userspace.
5. **Free primitive:** `__nf_unregister_net_hook()` later operates on the stale pointer, enabling a free of attacker-influenced memory.

CVE-2024-26925 (double free via GC race):

1. Build a set with elements eligible for async GC (timeouts) so `nft_rhash_gc()` / `nft_trans_gc_*` is active.
2. Submit a transaction batch whose abort path takes `NFNL_ABORT_AUTOLOAD`, causing `nf_tables_module_autoload()` to drop `commit_mutex` inside the `gc_seq` window.
3. Race the async GC worker so it collects elements within the now-invalidated `gc_seq` epoch → the same element is freed twice.

??? example "From UAF to root via core_pattern (CVE-2024-26808 PoC shape)"
    The Google kernelCTF write-up chains the bug into a data-only privilege escalation:
    ```
    UAF leak  -> recover kernel addresses
    reclaim freed page as pipe_buffer objects
    vmsplice() to map kernel pages into the pipe
    overwrite core_pattern with "|/path/to/payload"
    trigger a crash -> payload runs as root
    ```
    See [core_pattern overwrite privesc](core-pattern-overwrite-privesc.md) and [page UAF](page-uaf.md) for the data-only finisher; exact offsets are build-specific.

!!! warning "Different root causes, same family"
    These two CVEs are bundled here because both are 2024 nf_tables UAF→LPE bugs, but they have *independent* fixes and *different* primitives (dangling device hook vs. GC double free). Do not assume patching one addresses the other.

## Detection

- KASAN use-after-free reports in `nf_hook_entry_head` / `nft_dump_basechain_hook` (26808) or in async GC paths `nft_rhash_gc` / `nft_trans_gc_work_done` (26925).
- Monitoring for unprivileged userns creation followed by netdev basechain churn or rapid transaction abort/autoload batches.

## Mitigation

- **CVE-2024-26808:** fix removes netdevices from inet/ingress basechains on `NETDEV_UNREGISTER`, clearing the stale hook reference (fixed in stable updates of the 6.x series).
- **CVE-2024-26925:** fix moves `nf_tables_module_autoload()` out of the `gc_seq` critical section — after `nft_gc_seq_end()` — so `commit_mutex` is never dropped mid-window (regression introduced ~v6.5, fixed in v6.9-rc3).
- Restrict unprivileged user namespaces to cut off `CAP_NET_ADMIN`.

## References

- [Google kernelCTF: CVE-2024-26808 Netfilter UAF leads to LPE](https://github.com/google/security-research/blob/master/pocs/linux/kernelctf/CVE-2024-26808_cos/docs/exploit.md)
- [oss-security: CVE-2024-26925 locking issue in nf_tables_abort()](https://www.openwall.com/lists/oss-security/2024/05/07/6)
- [Ubuntu security: CVE-2024-26925](https://ubuntu.com/security/CVE-2024-26925)
