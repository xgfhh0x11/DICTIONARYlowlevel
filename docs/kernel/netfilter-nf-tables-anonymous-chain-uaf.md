# netfilter nf_tables anonymous chain UAF (CVE-2023-3390)

> Mishandled error handling on `NFT_MSG_NEWRULE` leaves a dangling pointer to an anonymous set inside the same transaction, producing a use-after-free that escalates to root.

## Mechanism

!!! note
    nf_tables batches changes into a *transaction*. Objects referenced from the active
    transaction list must stay valid until commit or abort resolves them. The bug breaks
    this invariant: when a new rule that refers to an **anonymous set** fails to be added,
    the original error path tore the rule/expression down using the wrong transaction
    state, leaving the anonymous set both freed and still reachable in the same transaction.

The official CVE record states it directly: *"Mishandled error handling with
NFT_MSG_NEWRULE makes it possible to use a dangling pointer in the same transaction
causing a use-after-free."*

The fix's reasoning: expressions must be deactivated via the `NFT_TRANS_PREPARE` state,
not `NFT_TRANS_RELEASE`. `RELEASE` immediately destroys the anonymous set instead of
queueing it for the prepare phase, so the dangling reference survives into commit
processing.

## Walkthrough

The error-path diff (from the fixing commit) replaces an immediate release with a
prepare-then-destroy:

```c
/* before: */
nf_tables_rule_release(&ctx, rule);

/* after: */
nft_rule_expr_deactivate(&ctx, rule, NFT_TRANS_PREPARE);
nf_tables_rule_destroy(&ctx, rule);
```

Conceptual trigger:

1. From a `CAP_NET_ADMIN` context (reachable unprivileged via user namespaces) build a
   batch that creates a new rule referencing an anonymous set (e.g. an inline
   `{ ... }` set in an `nft` expression).
2. Force the rule add to fail after the anonymous set has been created/bound.
3. The error path releases the anonymous set but a dangling pointer remains on the
   transaction list; subsequent transaction processing dereferences freed memory.

Standard follow-on: reclaim the freed `nft_set`/element slab chunk with a controlled
spray object (e.g. `msg_msg`, `user_key_payload`), leak a kernel pointer to defeat
KASLR, then build an arbitrary read/write primitive.

## Detection

- KASAN reports a use-after-free in nf_tables transaction commit/abort paths.
- Auditing rtnetlink `NFNL_SUBSYS_NFTABLES` batches that deliberately error out on
  NEWRULE with anonymous sets is a useful heuristic.

## Mitigation

- Fixed by commit `1240eb93f0616b21c675416516ff3d74798fdc97`
  ("netfilter: nf_tables: incorrect error path handling with NFT_MSG_NEWRULE").
  Affected from 3.16 up to before 6.4.
- Restricting unprivileged user namespaces removes the attack surface for most
  local users.

## References

- [CVE-2023-3390 — official CVE record](https://cveawg.mitre.org/api/cve/CVE-2023-3390)
- [torvalds/linux commit 1240eb93 — incorrect error path handling with NFT_MSG_NEWRULE](https://github.com/torvalds/linux/commit/1240eb93f0616b21c675416516ff3d74798fdc97)
