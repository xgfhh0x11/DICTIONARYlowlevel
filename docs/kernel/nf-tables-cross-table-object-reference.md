# nf_tables cross-table object reference (CVE-2022-2586)

> An nf_tables object or expression on one table is allowed to reference an anonymous set living in a *different* table; deleting the table that owns the set frees it while the cross-table reference still dangles.

## Mechanism

nftables groups stateful objects (tables, chains, sets, rules, expressions) into per-table namespaces. The lifetime invariant the subsystem *intends* to enforce is that an object may only reference another object **inside the same table**, so that destroying a table (`NFT_MSG_DELTABLE`) tears down exactly the closure of objects that can still be reached. Expressions such as `nft_lookup` and `nft_dynset` hold a pointer to a `struct nft_set` and register a `struct nft_set_binding` on that set's `->bindings` list; the binding is what is supposed to keep the table-deletion order correct.

!!! note
    The bug is a missing same-table check at bind time. The transaction infrastructure introduced by commit `958bee14d071` ("netfilter: nf_tables: use new transaction infrastructure to handle sets") let an expression in table **A** bind to an *anonymous* set declared in table **B**. Because anonymous sets are reference-counted only within their owning table, deleting table **B** frees the `nft_set` even though an expression in still-live table **A** points at it. The invariant that "a table owns everything reachable from it" is violated: the freed set is reachable across the table boundary, giving a use-after-free that survives until table **A** dereferences the dangling pointer (e.g. on rule eval or its own teardown). Present since v3.16-rc1.

## Walkthrough

The trigger is a sequence of `libnftnl`/netlink batches that create two tables and make an object in one reference an anonymous set in the other:

```c
// Table B: holds an anonymous set ("__set0", NFT_SET_ANONYMOUS)
add_table("B");
add_anon_set("B");                 // allocates struct nft_set in B

// Table A: a lookup/dynset expression that binds the set from B
add_table("A");
add_rule_lookup("A", set_in="B");  // nft_lookup_init -> nf_tables_bind_set()
                                   //   list_add_tail(&binding, &set->bindings)

// Free the set out from under table A:
del_table("B");                    // nf_tables_table_destroy frees the anon set

// Dangling reference now lives in table A:
//   * evaluating A's rule, or
//   * del_table("A")
// dereferences the freed nft_set  -> UAF
```

- `nf_tables_bind_set()` never checks `set->table == ctx->table`, so the binding succeeds across tables.
- `NFT_MSG_DELTABLE` on **B** walks B's sets and frees the `nft_set` (typically a `kmalloc` chunk); A's expression keeps the stale pointer.
- The next access from **A** is the UAF; reclaiming the freed `nft_set` with attacker-controlled bytes turns it into a fake-set primitive (forged `->ops`, `->udata`, `->bindings`).

!!! warning
    The window is large and stable: the freed object is not touched until the second table interacts with it, so an attacker can groom the slab in between. This is the same fake-set escalation surface used by [CVE-2022-32250](nf-tables-limited-uaf.md), differing only in *how* the set is freed early.

## Detection

KASAN reports a use-after-free in `nft_lookup_eval` / `nf_tables_*destroy` paths referencing a set freed during `nf_tables_table_destroy`. The discovery was via ZDI (ZDI-CAN-17470, Team Orca of Sea Security).

## Mitigation

Requires `CAP_NET_ADMIN` in some user or network namespace — disabling unprivileged user namespaces (`kernel.unprivileged_userns_clone=0` / `user.max_user_namespaces=0`) removes the unprivileged path. The fix enforces that a referenced set belongs to the same table (rejecting cross-table binds). Update to a patched kernel.

## References

- [CVE-2022-2586 — Linux kernel nf_tables cross-table reference UAF (oss-security)](https://www.openwall.com/lists/oss-security/2022/08/09/5)
- [Red Hat Bugzilla 2114878 — CVE-2022-2586](https://bugzilla.redhat.com/show_bug.cgi?id=2114878)
