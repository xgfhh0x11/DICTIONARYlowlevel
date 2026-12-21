# nf_tables OOB write (CVE-2022-34918)

> A type confusion between `NFT_DATA_VALUE` and `NFT_DATA_VERDICT` in `nft_set_elem_init()` lets a CAP_NET_ADMIN user write attacker-controlled data past a too-small slab allocation.

## Mechanism

!!! note "The invariant that breaks"
    When an element is added to an nftables set, the kernel allocates a slab buffer whose size is derived from the element *template length* (`tmpl->len`), then `memcpy`s the element data into it using a *separately tracked* length (`set->dlen`). The implicit invariant is: **the bytes copied into the extension area never exceed the bytes the template reserved for them.**

    `nft_data_init()` parses the user-supplied data into one of two shapes:

    - `NFT_DATA_VALUE` — raw bytes (a key/value), length validated against `set->dlen`.
    - `NFT_DATA_VERDICT` — a 16-byte `struct nft_verdict` (a chain jump/accept/drop), historically *exempt* from the `desc->len == set->dlen` length check.

    A set is created declaring a data length (e.g. `dlen = 8`). The element template is then built from a value-typed descriptor of that size. But the data is parsed as a **verdict**, whose `desc->len` (`sizeof(struct nft_data)` = 16) is larger and was never reconciled with `set->dlen`. The allocation is sized for the value path while the copy length follows the verdict path — a classic size-confusion heap overflow. Because the attacker controls the difference and the freed-adjacent data, this is a powerful linear write primitive.

## Walkthrough

The bug lives in the set-element add path. Conceptually:

```c
/* net/netfilter/nf_tables_api.c (pre-patch, simplified) */
err = nft_data_init(ctx, &elem.data.val, sizeof(elem.data), &desc,
                    nla[NFTA_SET_ELEM_DATA]);
/* desc.type may be NFT_DATA_VERDICT (len 16) or NFT_DATA_VALUE (len == set->dlen) */

/* template length comes from the *value* assumption ... */
tmpl  = ...; /* sized for set->dlen */
/* ... but the verdict copy uses the larger desc.len */
elem.priv = nft_set_elem_init(set, &tmpl, elem.key.val.data,
                              elem.key_end.val.data, elem.data.val.data,
                              timeout, expiration, GFP_KERNEL);
```

Inside `nft_set_elem_init()` the allocation and copy disagree:

```c
void *elem = kzalloc(set->ops->elemsize + tmpl->len, gfp);  /* small */
...
memcpy(nft_set_ext_data(ext), data, set->dlen);             /* writes set->dlen bytes */
```

Trigger sketch (all over netlink/`NFNL_SUBSYS_NFTABLES`, requires `CAP_NET_ADMIN`):

1. Enter a new user+network namespace (`unshare -Urn`) so an unprivileged process gains `CAP_NET_ADMIN` over the namespaced netfilter instance.
2. `NFT_MSG_NEWTABLE` / `NFT_MSG_NEWSET` — create a set with a small declared data length.
3. `NFT_MSG_NEWSETELEM` — add an element whose `NFTA_SET_ELEM_DATA` is encoded as a **verdict** so the length check is skipped, forcing the copy length to exceed the allocation.
4. Adjacent slab object is overwritten with controlled bytes.

??? example "Confirming the overflow with KASAN"
    A KASAN-instrumented kernel reports the out-of-bounds store at the `memcpy`:

    ```
    BUG: KASAN: slab-out-of-bounds in nft_set_elem_init
    Write of size N at addr ffff8880........ by task poc/NNN
     nft_set_elem_init+0x...
     nf_tables_newsetelem+0x...
     nfnetlink_rcv_batch+0x...
    Allocated by task NNN:
     kmalloc / nft_set_elem_init
    ```

    The exact write size depends on the chosen `set->dlen` and verdict length; treat the numbers above as illustrative.

!!! warning "Footgun: this is an allocator-adjacent linear write"
    The primitive overflows into whatever follows the element allocation in its kmalloc cache. Reliable exploitation requires heap grooming so a useful victim object (e.g. an elastic object with a length/pointer field) sits immediately after the element. See [elastic objects](elastic-objects.md).

## Detection

- KASAN slab-out-of-bounds reports rooted in `nft_set_elem_init` / `nf_tables_newsetelem`.
- Auditing for unprivileged processes creating user namespaces and issuing `NFNL_SUBSYS_NFTABLES` batches.

## Mitigation

- The fix makes the `desc->len != set->dlen` length check apply uniformly, removing the `NFT_DATA_VERDICT` exemption.
- Restrict unprivileged user namespaces (`kernel.unprivileged_userns_clone=0` on distros that expose it; `user.max_user_namespaces=0`), the standard `CAP_NET_ADMIN` gate for nf_tables bugs.
- See [netfilter nf_tables hardened exploitation](netfilter-nf-tables-hardened-exploitation.md) for how mitigations (CONFIG_RANDOM_KMALLOC_CACHES, etc.) raise the bar on the post-overflow stage.

## References

- [oss-security: Netfilter heap buffer overflow in nft_set_elem_init](https://www.openwall.com/lists/oss-security/2022/07/05/1)
- [Red Hat Bugzilla 2104423 (CVE-2022-34918)](https://bugzilla.redhat.com/show_bug.cgi?id=2104423)
