# netfilter nft_set_elem_init OOB write (CVE-2022-34918)

> A type confusion between nf_tables verdict data and value data makes `nft_set_elem_init()` overflow a heap set-element buffer by up to ~48 bytes, escalated to root ("a crack of the Linux firewall").

## Mechanism

!!! note
    An nf_tables set element carries data whose length depends on its *type*. The
    invariant is that the buffer sized for an element must match the length used to copy
    into it. The bug confuses a `NFT_DATA_VERDICT` element with a `NFT_DATA_VALUE` set:
    the parsed descriptor length (`desc->len`) differs from the set's declared data
    length (`set->dlen`), so the element is sized with one length and copied with another.

When an element of type `NFT_DATA_VERDICT` is added to a set whose data type is
`NFT_DATA_VALUE`, `nft_set_elem_init()` allocates using one length and `memcpy`s using
the larger one, overflowing the heap chunk by a controllable amount up to **48 bytes**.

## Walkthrough

The bug affects kernels through **5.18.9**. RandoriSec's public PoC turns the bounded
overflow into an arbitrary write:

1. Add a set with value-typed data, then add an element carrying verdict data so
   `desc->len != set->dlen`.
2. The over-long copy in `nft_set_elem_init()` overruns into the adjacent heap object.
3. The writeup corrupts the `list_head` of an adjacent object, converting the linear
   overflow into a `list_del()`-style arbitrary write primitive.
4. From there, standard LPE: leak/locate, then overwrite a target to gain root.

??? example "Public artifacts"
    - PoC: `github.com/randorisec/CVE-2022-34918-LPE-PoC`
    - Metasploit module: `netfilter_nft_set_elem_init_privesc`
    - Reported/exploited by Arthur Mongodin (RandoriSec).

!!! warning
    "OOB write" is the downstream effect; the root cause is a **type confusion**
    (verdict vs. value data) — important when reasoning about the fix and variants.

## Detection

- KASAN slab-out-of-bounds write in `nft_set_elem_init()`.
- Adding verdict-typed elements to value-typed sets is anomalous.

## Mitigation

- Patched in the 5.18.x stable series and backports; reachable from an unprivileged
  user via user namespaces, so restricting them mitigates locally.

## References

- [CVE-2022-34918: A crack in the Linux firewall (RandoriSec)](https://blog.randorisec.fr/fr/crack-linux-firewall/)
- [Red Hat Bugzilla 2104423 — heap overflow in nft_set_elem_init()](https://bugzilla.redhat.com/show_bug.cgi?id=2104423)
- [GitHub Advisory GHSA-9v26-h3ph-p8v7 (CVE-2022-34918)](https://github.com/advisories/GHSA-9v26-h3ph-p8v7)
