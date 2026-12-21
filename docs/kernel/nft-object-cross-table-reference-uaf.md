# nft_object cross-table reference UAF (CVE-2022-2586)

> An nftables object or expression can reference a set living in a *different* table; deleting that other table frees the set while the cross-table reference still points at it, yielding a use-after-free exploitable to root with CAP_NET_ADMIN.

## Mechanism

!!! note "References must not cross a lifetime boundary"
    In nf_tables, lifetime is managed *per table*: deleting a table tears down and frees its sets, chains, and objects as one transactional unit. The implicit invariant is that **a reference from object A to set B is only valid while both live in the same table**, because that is the only lifetime the binding/refcount logic accounts for.

    nf_tables lets you look up a set by name within a context, and the binding path did not enforce that the referenced set belonged to the *same* table as the referencing object/expression. So an object (or expression, e.g. a lookup/dynset) in **table T1** could bind a set in **table T2**. The set's binding refcount is tracked under T2's lifetime, not T1's. When **T2 is deleted**, its set is freed — but T1's object still holds a pointer to the now-freed `struct nft_set`. Any later use of that object dereferences freed memory: a textbook UAF. This is the same class as [nf_tables cross-table object reference](nf-tables-cross-table-object-reference.md), here specifically about the **set object's lifetime across tables**.

## Walkthrough

Driven over netlink (`NFNL_SUBSYS_NFTABLES`), requires `CAP_NET_ADMIN` in any user or network namespace (reachable unprivileged via `unshare -Urn`):

1. `NFT_MSG_NEWTABLE` **T2**, then `NFT_MSG_NEWSET` create set **S** inside T2.
2. `NFT_MSG_NEWTABLE` **T1**, then create an object/expression in T1 that references **S by name** (the lookup resolves S even though it lives in T2).
3. `NFT_MSG_DELTABLE` **T2** — S is freed as part of tearing down T2. T1's object retains a dangling `nft_set *`.
4. Trigger any operation in T1 that dereferences the freed set (e.g. evaluating the expression, or dumping/deleting T1) → use-after-free.
5. Between steps 3 and 4, reclaim S's slab with a controlled object so the dereference reads/writes attacker-shaped memory. See [elastic objects](elastic-objects.md) for suitable reclaim primitives.

??? example "KASAN signature"
    ```
    BUG: KASAN: use-after-free in nf_tables_...   (set dereference)
    Read/Write of size N at addr ffff8880........ by task poc/NNN
    Freed by task NNN:
     kfree / nft_set_destroy   (during table T2 teardown)
    ```
    Function names and sizes vary by kernel; reproduce before quoting specifics.

!!! warning "Introduced ~v3.16, very wide exposure"
    The bug was introduced by commit 958bee14d071 ("netfilter: nf_tables: use new transaction infrastructure to handle sets"), present since v3.16-rc1 — meaning nearly a decade of kernels were affected. ZDI tracked it as ZDI-CAN-17470 (Team Orca of Sea Security).

## Detection

- KASAN use-after-free on `nft_set` objects during table delete/dump after cross-table set references.
- Auditing transactions where a set is looked up by name and the resolved set's table differs from the referencing object's table.

## Mitigation

- The fix enforces that referenced sets belong to the same table (rejecting/blocking cross-table set references), so a set cannot be freed out from under a live reference.
- Restrict unprivileged user namespaces (`user.max_user_namespaces=0`) to remove the `CAP_NET_ADMIN` foothold.

## References

- [oss-security: CVE-2022-2586 - Linux kernel nf_tables cross-table reference UAF](https://www.openwall.com/lists/oss-security/2022/08/09/5)
- [oss-security: N-day exploit for CVE-2022-2586 (nft_object UAF)](https://www.openwall.com/lists/oss-security/2022/08/29/5)
- [Red Hat Bugzilla 2114878 (CVE-2022-2586)](https://bugzilla.redhat.com/show_bug.cgi?id=2114878)
