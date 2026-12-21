# nf_tables nft_set UAF (CVE-2022-32250)

> The `NFT_STATEFUL_EXPR` check runs *after* an expression is bound into a set, so a rejected non-stateful expression is freed but left on the set's bindings list — a dangling reference escalated to root.

## Mechanism

!!! note
    nf_tables only allows *stateful* expressions to be embedded in a set. The invariant
    is that an expression must be validated as stateful **before** it is bound. The buggy
    order validated it afterward, so a non-stateful expression got bound, then freed,
    while staying linked in `set->bindings`.

The buggy sequence:

1. `nft_expr_init()` runs `expr->ops->init()`, which for a lookup/dynset subexpression
   calls `nf_tables_bind_set()` — adding the expr to `set->bindings` and bumping
   `set->use`.
2. Only afterward does the code check `NFT_EXPR_STATEFUL` and reject non-stateful
   expressions.
3. On rejection, `nft_expr_destroy()` frees the expression but does **not** unlink it
   from `set->bindings`.
4. The freed chunk remains referenced on the bindings list → use-after-free.

## Walkthrough

The fix (`520778042ccca019f3ffa136dd0ca565c486cedd`, "disallow non-stateful expression
in sets earlier") moves the `NFT_EXPR_STATEFUL` check ahead of `expr->ops->init()` and
drops the late check. Affects nf_tables_api.c through 5.18.1 (fixed 5.18.2); reported by
Aaron Adams (NCC Group).

Two public exploits land the freed `nft_expr` chunk in **kmalloc-64**:

- **Theori (mqueue / msg_msg):** spray POSIX message-queue nodes to reclaim the chunk;
  overlapping the dangling `binding.next` with message-list pointers gives controlled
  reads via `mq_timedreceive`, a KASLR leak via an RCU callback pointer, then an
  arbitrary write to overwrite `modprobe_path`.
  (PoC: `github.com/theori-io/CVE-2022-32250-exploit`.)
- **NCC Group / anatomic.rip:** reclaim the chunk with `user_key_payload`
  (add_key/keyctl) so `binding.next` overlaps controlled key data for a heap-pointer
  leak, then a `list_del()`-style write primitive.

!!! warning
    Reachable from an unprivileged user via user namespaces. Exact NCC byte offsets are
    not reproduced here (the NCC page was unreachable); they are corroborated by the
    Theori writeup and the commit.

## Detection

- KASAN use-after-free against a freed `nft_expr` referenced from `set->bindings`.
- Adding non-stateful expressions to sets is anomalous.

## Mitigation

- Patched in the 5.18.x stable series and backports.
- Restrict unprivileged user namespaces.

## References

- [NVD — CVE-2022-32250](https://nvd.nist.gov/vuln/detail/CVE-2022-32250)
- [torvalds/linux commit 520778042ccc — disallow non-stateful expression in sets earlier](https://github.com/torvalds/linux/commit/520778042ccca019f3ffa136dd0ca565c486cedd)
- [Theori — Linux kernel exploit CVE-2022-32250 with mqueue](https://theori.io/blog/linux-kernel-exploit-cve-2022-32250-with-mqueue)
