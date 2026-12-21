# nf_tables anonymous set UAF (CVE-2023-32233)

> A deleted anonymous set is not toggled inactive in the next generation, so a batch request can still update/destroy it — a use-after-free turned into arbitrary kernel read/write and root.

## Mechanism

!!! note
    nf_tables uses a *generation* (genmask) scheme: when a rule binding an anonymous set
    is deleted in a transaction, the set must be toggled to the next-generation
    "inactive" state so no further update can touch it. The bug is that
    `nf_tables_deactivate_set()` failed to mark an anonymous `nft_set` inactive on
    deletion, so stale references survived into `nf_tables_commit()`.

Because the set was never flagged inactive, a user could still perform updates or a
second deactivate+destroy on a set already slated for removal, producing wild writes
(KASAN reports a write at an invalid address during commit).

## Walkthrough

The fix adds `nf_tables_activate_set()` and reworks the activate paths
(`nft_dynset_activate`, `nft_lookup_activate`, `nft_objref_map_activate`) to *"toggle
deleted anonymous sets as inactive in the next generation … Clear the generation bitmask
in case the transaction is aborted."*

Google kernelCTF exploitation outline:

1. Spray `nft_chain` structures whose user-controlled `udata` field (via `nla_memdup()`)
   lands in **kmalloc-256**, plus fake `nft_rule` objects overlapping the freed set.
2. Leak `nft_expr_ops` pointers (KASLR break) and heap addresses from linked-list
   pointers exposed through the dangling set.
3. Gain RIP control via a fake rule whose `expr->ops` pointer is attacker-controlled:
   deletion calls `nft_rule_expr_deactivate()` → `expr->ops->deactivate()`.
4. ROP "Telefork": `find_task_by_vpid(1)` → `switch_task_namespaces()` (init_nsproxy)
   → `commit_creds(&init_cred)`.

!!! warning
    Reported by Patryk Sondej and Piotr Krysiuk; reachable from an unprivileged user via
    user namespaces.

## Detection

- KASAN use-after-free / wild write inside `nf_tables_commit()`.
- Batches that delete anonymous sets and immediately re-reference them are anomalous.

## Mitigation

- Fixed by commit `c1592a89942e9678f7d9c8030efa777c0d57edab`
  ("netfilter: nf_tables: deactivate anonymous set from preparation phase").
  Affected through 6.3.1.
- Disable unprivileged user namespaces to remove local reach.

## References

- [CVE-2023-32233: Privilege escalation in Linux Kernel due to a Netfilter nf_tables vulnerability (Tarlogic)](https://www.tarlogic.com/blog/cve-2023-32233-vulnerability/)
- [torvalds/linux commit c1592a8 — deactivate anonymous set from preparation phase](https://github.com/torvalds/linux/commit/c1592a89942e9678f7d9c8030efa777c0d57edab)
- [Google security-research kernelCTF exploit doc (CVE-2023-32233)](https://github.com/google/security-research/blob/master/pocs/linux/kernelctf/CVE-2023-32233_mitigation/docs/exploit.md)
