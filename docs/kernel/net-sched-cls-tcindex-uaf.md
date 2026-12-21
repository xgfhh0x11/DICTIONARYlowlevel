# net/sched cls_tcindex UAF (CVE-2023-1829)

> A double-free / use-after-free in the `tcindex` traffic-control classifier: deleting a "perfect hash" filter frees its `tcf_exts` actions without deactivating the filter, so the stale pointer is freed a second time on teardown — an unprivileged local root primitive.

## Mechanism

!!! note
    The `tcindex` (traffic control index) classifier stores filters in either a
    *hash* table or, for a small mask/hash key range, a **perfect hash** array of
    `tcindex_filter_result` structures. Each result embeds a `tcf_exts` holding an
    `actions` pointer. `tcindex_delete()` is supposed to (1) detach the filter from
    the lookup structure and (2) RCU-free the result. For perfect-hash filters it
    skips step (1): the filter is **never deactivated**, yet its `exts->actions`
    array is freed via `tcf_exts_destroy()`. The classifier still holds a live
    reference to that result. When the chain/qdisc is later flushed
    (`tcindex_destroy()` → `tcf_exts_destroy()`), the *same* `actions` allocation is
    freed again. The invariant violated is the standard "a freed object must be
    unreachable": here a freed allocation remains reachable through the un-deactivated
    perfect-hash slot, giving a controllable double-free → use-after-free in a
    GFP_KERNEL kmalloc cache.

## Walkthrough

The classifier is reachable from an unprivileged user namespace (`CAP_NET_ADMIN`
inside a new `userns`). A perfect hash is selected by choosing a small mask so the
key space fits the perfect-hash threshold.

```c
/* create a netns we control, gaining CAP_NET_ADMIN over it */
unshare(CLONE_NEWUSER | CLONE_NEWNET);
```

Then create a qdisc and a `tcindex` filter with small `hash`/`mask` so the perfect
hash path is taken, attach an action, and delete it to trigger the first free:

```sh
tc qdisc add dev lo root handle 1: htb
# small mask => perfect hash; attach an action so exts->actions is allocated
tc filter add dev lo parent 1: handle 1 protocol ip prio 1 \
   tcindex mask 0x1 shift 0 \
   action gact drop
# delete the perfect-hash filter -> tcindex_delete() frees exts->actions
tc filter del dev lo parent 1: handle 1 protocol ip prio 1 tcindex
```

The freed chunk lands in `kmalloc-0x100` (the GFP_KERNEL cache used by
`exts->actions`). Before the second free, reclaim the slot with an attacker-shaped
object.

??? example "STAR Labs exploitation chain (CVE-2023-1829)"
    1. **Reclaim** the freed `0x100` chunk with `nft` table `udata` (user data) to
       gain a write into the dangling allocation.
    2. **Leak** heap and kernel base by reclaiming with an `nft_object` (counter ops):
       `nft_obj_dump()` reads `nft_object.ops` / list pointers, disclosing
       `kmalloc` and image addresses.
    3. **Control flow**: forge a fake `nft_object.ops` pointing into controlled heap,
       call it via `nft_obj_dump()`, then overwrite **`modprobe_path`** so the next
       `execve()` of a bad-magic file runs an attacker script as root.

    Flushing the chain triggers the second free
    (`tcindex_destroy()` → `tcf_exts_destroy()`), completing the UAF on the
    already-reclaimed object.

A bare double-free PoC produces a `kernel BUG`/KASAN `double-free` splat in
`tcf_exts_destroy` / `kfree`.

## Detection

- KASAN reports `use-after-free` / `double-free` originating in
  `tcf_exts_destroy()` from the `tcindex` path.
- Audit/eBPF telemetry on `tc` filter add/delete from inside unprivileged user
  namespaces is a strong signal; the perfect-hash trigger requires a small-mask
  `tcindex` filter add immediately followed by delete + chain flush.

## Mitigation

- Fixed by commit `8c710f75256bb3cf05ac7b1672c82b92c43f3d28`; the fix ultimately
  **removed the `TCINDEX` classifier** from the kernel entirely.
- Defense in depth: set `kernel.unprivileged_userns_clone=0` (or
  `user.max_user_namespaces=0`) and disable `CONFIG_NET_CLS_TCINDEX` to remove the
  attack surface.

## References

- [STAR Labs — Breaking the Code: Exploiting and Examining CVE-2023-1829 in cls_tcindex](https://starlabs.sg/blog/2023/06-breaking-the-code-exploiting-and-examining-cve-2023-1829-in-cls_tcindex-classifier-vulnerability/)
- [oss-security — CVE-2023-1281, CVE-2023-1829: tcindex classifier vulnerabilities](https://seclists.org/oss-sec/2023/q2/14)
- [Ubuntu Security — CVE-2023-1829](https://ubuntu.com/security/CVE-2023-1829)
