# nft_pipapo inactive element UAF (CVE-2023-6817)

> `nft_pipapo_walk()` does not skip inactive set elements, so one transaction can deactivate the same element twice — a double-deactivation that becomes a slab use-after-free when the destroy worker runs.

## Mechanism

!!! note
    In nf_tables, `NFT_MSG_DELSETELEM` *deactivates* an element (clears its
    next-generation active flag) rather than freeing it immediately; the real free
    happens later in `nf_tables_trans_destroy_work()` after commit. The invariant a set
    walk must honor is to skip elements that are not active in the current generation.
    The pipapo walk ignored it.

`nft_pipapo_walk()` (`net/netfilter/nft_set_pipapo.c`) iterated every element without
checking `iter->genmask`. So issuing `NFT_MSG_DELSETELEM` twice in one transaction
deactivates each element twice; the second deactivation operates on an element already
queued for destruction, producing a slab UAF when the destroy worker frees it.

## Walkthrough

The fix adds an active-check before invoking the walk callback:

```c
/* in the pipapo walk loop, before iter->fn(...) */
if (!nft_set_elem_active(&e->ext, iter->genmask))
        goto cont;
```

Conceptual reproduction (reporter's PoC; requires `CAP_NET_ADMIN`, reachable via user
namespaces):

1. Create a pipapo set (the concatenated-range set type).
2. In a single transaction, issue `NFT_MSG_DELSETELEM` twice over the same element.
3. Both deactivations succeed; the destroy worker later frees an already-referenced
   object → slab use-after-free (KASAN "slab-use-after-free" in
   `nf_tables_trans_destroy_work()` on v6.7-rc4).

Build line from the report:

```sh
gcc -o poc poc.c -lnftnl -lmnl
```

!!! warning
    Bug present since the pipapo set type was introduced (`3c4287f62044`); reported by
    Xingyuan Mo (IceSword Lab).

## Detection

- KASAN slab-use-after-free in `nf_tables_trans_destroy_work()` tied to pipapo sets.
- Double `DELSETELEM` of one element in a single batch is anomalous.

## Mitigation

- Fixed before v6.7-rc5 by commit `317eb9685095678f2c9f5a8189de698c5354316a`
  ("netfilter: nft_set_pipapo: skip inactive elements during set walk").
  Affected ~5.6 through 6.7.
- Disable unprivileged user namespaces to remove local reach.

## References

- [oss-security — CVE-2023-6817: nft_set_pipapo use-after-free](https://www.openwall.com/lists/oss-security/2023/12/22/6)
- [NVD — CVE-2023-6817](https://nvd.nist.gov/vuln/detail/CVE-2023-6817)
