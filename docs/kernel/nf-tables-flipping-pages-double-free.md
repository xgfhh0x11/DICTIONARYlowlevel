# nf_tables Flipping Pages double-free (CVE-2024-1086)

> `nft_verdict_init()` accepts a *positive* drop error, so a rule's verdict can be masked as `NF_DROP` (which frees the skb) yet read back as `NF_ACCEPT` (which keeps processing the freed skb) — a double-free escalated to root via a page-level cross-cache attack.

## Mechanism

A netfilter hook returns a verdict to `nf_hook_slow()`. The low bits are the action (`NF_DROP`, `NF_ACCEPT`, `NF_QUEUE`, …) extracted with `NF_VERDICT_MASK`; for `NF_DROP` the upper bits carry an **errno** retrieved with `NF_DROP_GETERR()`. The verdict an nftables rule emits is built in `nft_verdict_init()`, which is supposed to constrain what userspace can place there.

!!! note
    The invariant that breaks is "a single verdict value has one consistent meaning." `nft_verdict_init()` validated the verdict code but allowed a **positive** value in the drop-error field. Pick `0xffff0000`: `0xffff0000 & NF_VERDICT_MASK == 0` decodes as `NF_DROP`, so `nf_hook_slow()` runs `kfree_skb_reason(skb, ...)` and frees the `sk_buff`. But `NF_DROP_GETERR(0xffff0000)` returns a *positive* number that the caller treats like `NF_ACCEPT` (continue), so the packet path keeps using — and eventually frees again — the already-freed skb. One verdict means both "drop+free" and "accept+continue," yielding a double-free of the `sk_buff` (and its `->head` backing allocation). The fix (`f342de4e2f33`) rejects positive drop errors in `nft_verdict_init()`.

## Walkthrough

The trigger is data-only: insert an nftables rule whose verdict register holds the crafted value, then route a packet through the hook.

```c
// conceptual: a rule that yields a verdict of 0xffff0000
//   NF_VERDICT_MASK -> NF_DROP   (kfree_skb path)
//   NF_DROP_GETERR  -> +1        (looks like NF_ACCEPT to the caller)
nft_add_rule_immediate_verdict(table, chain, 0xffff0000);
send_packet_through_hook();        // skb freed once, then used+freed again
```

The skb's `->head` is a `kmalloc` allocation whose size tracks the packet length, so the attacker chooses *which* slab cache the double-freed object lands in by sizing packets — from `kmalloc-256` up to **order-4 (64 KiB) pages** straight from the buddy allocator.

??? example "Flipping Pages: page-level cross-cache to Dirty Pagedirectory"
    The "Flipping Pages" writeup (Notselwyn / pwning.tech) drives the double-free at **page granularity** rather than object granularity:

    1. Size the skb so `->head` is an **order-0 page** double-freed back to the per-CPU page (PCP) allocator.
    2. Drain/juggle the PCP freelist and the page refcount so the buddy allocator hands the *same physical page* out twice for two different purposes.
    3. Reclaim the page once as a **PTE/PMD page-table page** and once as attacker-writable data, so writing the "data" view edits live page-table entries — the **Dirty Pagedirectory** primitive giving arbitrary physical read/write.
    4. Use that to locate and overwrite `modprobe_path` (or patch `cred`), gaining root without touching the filesystem.

    The page-table double-mapping avoids slab freelist corruption checks and works across kernels v5.14–v6.6 without recompiling. See [cross-cache attack](cross-cache-attack.md) and [Dirty Pagetable](dirty-pagetable-page-table-data-only-attack.md).

!!! warning
    `kfree_skb`-based double-frees are timing sensitive: IP fragmentation/reassembly is used to widen the lifetime of the skb between the two frees so the page can be re-grabbed deterministically.

## Detection

KASAN reports a double-free / use-after-free originating in the skb free path after a netfilter `NF_DROP` verdict; the positive-errno verdict value (high bits set, low bits zero) is the signature. Hardened-page-allocator freelist randomization makes the page-level variant noisier but not blocked.

## Mitigation

Requires `CAP_NET_ADMIN` in a user/network namespace — disable unprivileged user namespaces (`user.max_user_namespaces=0`) to remove the unprivileged trigger. The real fix is commit `f342de4e2f33` ("netfilter: nf_tables: reject QUEUE/DROP verdict parameters") which rejects positive drop errors. Update to a kernel past the February 2024 patch.

## References

- [Flipping Pages: nf_tables analysis and hardened exploitation (Notselwyn / pwning.tech)](https://pwning.tech/nftables/)
- [oss-security — CVE-2024-1086: use-after-free in nft_verdict_init()](https://www.openwall.com/lists/oss-security/2024/04/10/22)
