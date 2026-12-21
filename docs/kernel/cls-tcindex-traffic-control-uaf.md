# cls_tcindex traffic-control UAF (CVE-2023-1829)

> The perfect-hash path of the tcindex packet classifier frees a filter's action array without unlinking the filter, leaving a reachable dangling pointer that is freed again on teardown.

## Mechanism

In `net/sched/cls_tcindex.c`, the **tcindex** classifier stores filter results two ways. The **perfect-hash** path (chosen when mask/hash/shift give a small index range) keeps `tcindex_filter_result` objects in a pre-allocated, directly-indexed array `p->perfect` — never unlinked. The **imperfect-hash** path keeps them in a hash table `p->h` of linked lists, unlinked before destruction. Each result carries a `struct tcf_exts exts` whose `exts->actions` is a separately `kmalloc`'d array.

!!! note
    In `tcindex_delete()` the imperfect path unlinks the filter *and* frees `exts->actions` (consistent), but the perfect path frees `exts->actions` (via `tcf_exts_destroy()`) **without** deactivating/unlinking the result from `p->perfect` and without clearing the dangling pointer. A later chain/qdisc teardown walks the same still-reachable result and frees `exts->actions` again — a double-free / UAF of the action objects. Only the perfect path leaves a freed object reachable.

The fix (commit `8c710f75256b`, "net/sched: Retire tcindex classifier") removed the classifier entirely.

## Walkthrough

Using rtnetlink helpers (STAR Labs "Breaking the Code"):

```c
rt_newqdisc(sock, link_id, 0x10000);   // create the qdisc
rt_addclass(sock, link_id, 0x00001);   // add a class
rt_addfilter(sock, link_id, 2, 1);     // add a PERFECT-hash tcindex filter WITH actions
rt_delfilter(sock, link_id, 1);        // tcindex_delete(): FIRST kfree(exts->actions)
rt_delchain(sock, link_id);            // chain teardown: SECOND free of same exts->actions
```

- First free: deleting the perfect-hash filter schedules `tcindex_destroy_rexts_work` → frees the ~0x100-byte `exts->actions`, but never deactivates the result in `p->perfect`.
- Second free (UAF/double-free): chain deletion follows `tc_ctl_chain → tcf_chain_flush → tcf_proto_put → tcf_proto_destroy → tcindex_destroy → tcindex_destroy_rexts_work → __tcindex_destroy_rexts → tcf_exts_destroy → kfree(exts->actions)` on the already-freed pointer.

??? example "Exploitation primitive (STAR Labs / Pwn2Own Ubuntu LPE)"
    The freed ~0x100-byte `GFP_KERNEL` chunk is reclaimed by spraying `nft_object` via nftables, keeping a netfilter `table->udata` pointing at it. This allows: (1) leaking pointers via `nf_tables_gettable` (KASLR defeat), (2) forging `nft_object->ops`, (3) calling a hijacked function pointer via `nft_object_dump()`, and (4) overwriting `modprobe_path` for root.

## Detection

The double-free surfaces as a KASAN double-free/UAF splat in `tcf_exts_destroy` during teardown; syzkaller was the discovery vector.

## Mitigation

Requires `CAP_NET_ADMIN` (typically via unprivileged user namespaces). Pre-patch mitigation: disable unprivileged user namespaces (`kernel.unprivileged_userns_clone=0`). Real fix: a kernel past `8c710f75256b` (classifier removed); distros backported by removing/disabling `CONFIG_NET_CLS_TCINDEX`.

## References

- [Breaking the Code — Exploiting CVE-2023-1829 in cls_tcindex (STAR Labs)](https://starlabs.sg/blog/2023/06-breaking-the-code-exploiting-and-examining-cve-2023-1829-in-cls_tcindex-classifier-vulnerability/)
- [commit 8c710f75256b — net/sched: Retire tcindex classifier](https://github.com/torvalds/linux/commit/8c710f75256bb3cf05ac7b1672c82b92c43f3d28)
