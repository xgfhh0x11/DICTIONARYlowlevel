# nf_tables nft_object UAF (CVE-2022-2586)

> A set in one table can reference an nft object/set in a *different* table; when that other table is deleted and freed, the dangling cross-table reference yields a use-after-free escalated to root.

## Mechanism

!!! note
    nf_tables resolves a set by `SET_ID` from the in-flight transaction batch. The
    invariant is that a referenced set must belong to the **same table** being committed.
    `nft_set_lookup_byid()` (via `nft_set_lookup_global()`) resolved the SET_ID without
    checking `set->table == table`, allowing a cross-table reference.

The disclosure puts it plainly: *"A feature in netfilter allows referencing sets from
other tables in the same batch."* So an object in table B can bind a set in table A.
When table A is deleted, *"all the member objects, as well as the table itself, are
kfree()'d, but the references will be kept in the second table, so we can reach a
use-after-free condition."*

## Walkthrough

The fix adds the missing table check:

```c
if (id == nft_trans_set_id(trans) &&
    set->table == table &&
    nft_active_genmask(set, genmask))
```

Qualys N-day exploitation (Alejandro Guerrero; bug by Team Orca of Sea Security):

1. KASLR leak: free a `0x1f`-sized `obj->key.name` allocation and spray `seq_operations`
   (0x20 bytes) to read back a `single_open` pointer.
2. Arbitrary read via the controlled freed-but-referenced nft_object name.
3. Heap-spray nft_object structs plus table userdata via `nla_memdup()` /
   `NFTA_TABLE_USERDATA` to plant a fake `nft_object_ops`.
4. Control flow by hijacking `obj->ops->eval()`; stack pivot
   (`push rdi ; pop rsp ; ... ; ret`) and ROP (`mov [rdx], rax ; ret`) to overwrite
   `modprobe_path`. Bypasses SMEP/SMAP/KASLR.

!!! warning
    Introduced in v3.16-rc1 (`958bee14d071`); fixed in 6.0-rc1. The mainline fix commit
    hash circulated in search summaries but could not be confirmed on a fetched page, so
    it is omitted here.

## Detection

- KASAN use-after-free in nf_tables commit when a deleted table's objects are touched.
- Batches that cross-reference sets/objects between tables are anomalous.

## Mitigation

- Patched in 6.0-rc1 and stable backports; the upstream patch *"do not allow SET_ID to
  refer to another table."*
- Disable unprivileged user namespaces to remove `CAP_NET_ADMIN`-in-netns reach.

## References

- [oss-security — CVE-2022-2586 original disclosure](https://www.openwall.com/lists/oss-security/2022/08/09/5)
- [oss-security — CVE-2022-2586 Qualys N-day exploit writeup](https://www.openwall.com/lists/oss-security/2022/08/29/5)
- [Red Hat Bugzilla 2114878 (CVE-2022-2586)](https://bugzilla.redhat.com/show_bug.cgi?id=2114878)
