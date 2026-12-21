# netfilter nf_tables double-free OtterRoot (CVE-2024-26809)

> The pipapo set destroy path frees elements that exist in both `priv->match` and `priv->clone`, double-freeing the same chunks — turned into a universal, symbol-less root by the OtterRoot exploit.

## Mechanism

!!! note
    The `nft_set_pipapo` set type keeps two views of its elements: a committed `match`
    and a working `clone`. The invariant is that each set element must be `kfree()`'d
    exactly once across those two views. When a set is marked dead (`set->dead`), the
    commit path skips clearing `priv->dirty`, so the destroy path walks **both** `match`
    and `clone` and frees the shared element pointers twice.

The official record states the fix: *"release elements in clone only from destroy path …
it is possible to destroy elements twice."* The `clone` holds a view of both
already-committed and not-yet-committed elements; without the dirty/clone bookkeeping the
destroy walk double-frees.

## Walkthrough

The initial double-free lands in **kmalloc-256**. OtterRoot (OtterSec / Pedro Pinto)
turns it into a universal LPE:

1. Trigger the pipapo double-free to get two references to one kmalloc-256 chunk.
2. Cross-cache pivot by manipulating `msg_msg->mlist.next` to reach **kmalloc-1k**.
3. Overlap a `pipe_buffer` with controlled data; hijack its `page` pointer into
   `vmemmap_base`.
4. Brute-force physical-KASLR alignment by scanning for the kernel-base signature
   through the corrupted `pipe_buffer` page pointer — no per-build symbols or ROP.
5. Overwrite `modprobe_path` to run an attacker-controlled binary as root.

!!! warning
    Heap spray objects used: `msg_msg` (both 256-byte and 1k variants) and
    `pipe_buffer`. The exploit is "universal" because it discovers the kernel base at
    runtime rather than relying on a hardcoded offset; OtterSec abused the patch gap for
    roughly two months as a 1-day.

??? example "Commit references (from writeup)"
    - Introduced: `9827a0e6e23bf43003cd3d5b7fb11baf59a35e1e`
    - `set->dead` enabler: `5f68718b34a531a556f2f50300ead2862278da26`
    - Fixed: `b0e256f3dd2ba6532f37c5c22e07cb07a36031ee`
      (NVD also lists backport `b36b83297ff4910dfc8705402c8abffd4bbf8144`)
    - Found by **lonial con** (kernelCTF); OtterRoot universal exploit by OtterSec.

## Detection

- KASAN double-free in `nft_pipapo_destroy()` / `nft_set_pipapo_match_destroy()`.
- An unprivileged process creating and destroying pipapo sets (concatenated-range
  sets) in rapid succession is suspicious.

## Mitigation

- Patched kernels free clone elements only from the destroy path. Affected stable lines
  span 5.10.130+ / 5.15.54+ / 6.1+ through the early 6.8.x series.
- Disable unprivileged user namespaces to remove `CAP_NET_ADMIN`-in-netns reach.

## References

- [OtterRoot: Netfilter Universal Root 1-day (OtterSec / Pedro Pinto)](https://osec.io/blog/2024-11-25-netfilter-universal-root-1-day/)
- [CVE-2024-26809 Detail — NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-26809)
