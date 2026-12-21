# nf_tables limited UAF (CVE-2022-32250)

> Binding a stateful expression to a set *during set creation* registers a `nft_set_binding` on the set's `->bindings` list, but the failed-validation cleanup frees the expression without unlinking it — leaving a dangling list node that a later expression turns into a controlled UAF write.

## Mechanism

When nftables creates a set with embedded expressions (`NFT_MSG_NEWSET`), `nft_set_elem_expr_alloc()` calls `nft_expr_init()`, which runs the expression's `->init` handler **before** the parent code re-checks the `NFT_EXPR_STATEFUL` flag. For `nft_lookup`/`nft_dynset`, that `->init` (`nft_lookup_init` → `nf_tables_bind_set`) appends a `struct nft_set_binding` onto the referenced set's `->bindings` doubly-linked list via `list_add_tail_rcu()`.

!!! note
    The invariant violated is "every node on a list is removed before its containing object is freed." If the embedded expression is not actually allowed to be stateful here, the parent rejects it and calls `nft_expr_destroy()` to free the expression — but the cleanup path forgets to `list_del` the `nft_set_binding` it just added. The set's `->bindings` list now contains a node living inside freed memory. The freed expression is small: `nft_lookup` lands in **kmalloc-48** (binding at offset 16), `nft_dynset` in **kmalloc-96** (binding at offset 56). Adding a *second* expression performs another `list_add_tail` whose `prev->next = new` / `new->prev = prev` writes land *through the dangling node*, i.e. a controlled write into a freed-then-reclaimed object. The fix unlinks the binding in the destroy path.

## Walkthrough

The "Settlers of Netlink" chain (NCC Group / Theori) turns one limited UAF write into a full LPE by triggering it four times. Conceptually:

```c
// 1. NEWSET with an embedded lookup/dynset expr that is NOT a valid
//    stateful expr here -> nf_tables_bind_set() adds the binding,
//    validation fails, nft_expr_destroy() frees the expr but leaves
//    the binding node on set->bindings  (dangling list node)
new_set_with_bad_dynset(set);

// 2. reclaim the freed kmalloc-96 chunk with a controlled object
spray_reclaim();                 // setxattr / FUSE / user_key_payload

// 3. add ANOTHER expr binding to the same set -> list_add_tail writes
//    next/prev pointers THROUGH the dangling node = controlled write
new_set_with_second_dynset(set);
```

??? example "Four UAFs: leak -> arbitrary free -> fake set -> ROP"
    - **UAF1 (leak):** the corrupting `list_add` write places a kernel *set address* into a reclaimed `user_key_payload`, which `keyctl(KEYCTL_READ)` returns to userspace — a kernel heap pointer leak.
    - **UAF2 (arbitrary free):** reclaim the freed slot with a `cgroup_fs_context` (kmalloc-96); the UAF write corrupts its `release_agent`/path pointer so that `close()`ing the fd frees an attacker-chosen `nft_set` — an arbitrary-free primitive.
    - **UAF3 (fake set / KASLR):** reclaim that freed `nft_set` via `setxattr`/FUSE to forge **FAKESET1** with `->udata` pointing at a real set and an inflated `->udlen`, so dumping the set OOB-reads adjacent objects (e.g. a `tty_struct`) and leaks the kernel image base — KASLR defeated.
    - **UAF4 (ROP):** forge **FAKESET2** with a corrupted `->ops` pointing at a fake op table; invoking an `NFT_EXPR_GC` expression (`nft_connlimit`) calls `set->ops->gc_init()` with controlled registers → pivot into a ROP chain that overwrites `modprobe_path`, then trigger module autoload for a root shell.

!!! warning
    The write primitive is *limited*: `list_add_tail` only lets you write two pointer-sized values (the list `next`/`prev`), and those values are themselves kernel addresses you do not fully control. The whole exploit is about laundering this weak write into stronger primitives via carefully chosen reclaim objects.

## Detection

KASAN flags a use-after-free write in `nf_tables_bind_set` / `list_add` after a rejected `NFT_MSG_NEWSET`; syzkaller-style fuzzing of set creation with stateful expressions reproduces it.

## Mitigation

Requires `CAP_NET_ADMIN` in a user/network namespace — disable unprivileged user namespaces to remove the unprivileged path. The fix removes the binding from `set->bindings` in the expression-destroy cleanup so no dangling node survives validation failure. Update to a patched kernel (fixed in 5.18.x and backports).

## References

- [SETTLERS OF NETLINK: Exploiting a limited UAF in nf_tables (CVE-2022-32250) — NCC Group / Theori](https://www.nccgroup.com/research-blog/settlers-of-netlink-exploiting-a-limited-uaf-in-nf_tables-cve-2022-32250/)
- [CVE-2022-32250 — Debian security tracker](https://security-tracker.debian.org/tracker/CVE-2022-32250)
