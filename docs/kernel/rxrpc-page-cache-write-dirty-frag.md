# rxrpc page-cache write Dirty Frag (CVE-2026-43500)

> "Dirty Frag": rxrpc's DATA/RESPONSE handlers only un-share a non-cloned skb that still carries externally-owned paged fragments, so the in-place AEAD decrypt writes through `splice()`-pinned read-only page-cache pages — a Dirty-Pipe-class page-cache write that edits files (e.g. `/etc/passwd`) and yields root.

## Mechanism

!!! note
    **Why it works:** the page cache holds the single in-RAM copy of a file's data, shared by all readers and protected by filesystem permission checks only on the *write* path. The "page-cache write" bug class (Dirty Pipe, "Copy Fail", Dirty Frag) all share one confusion: a subsystem performs an **in-place write over memory it assumes it privately owns, but which is actually a read-only page-cache page an unprivileged user pinned via `splice()`/`vmsplice()`**. The on-disk file is untouched, yet every reader afterward sees the attacker's bytes — enough to edit `/etc/passwd` and pivot to root, with no permission check ever consulted.

    Dirty Frag moves the pinned page from a *pipe buffer* (Dirty Pipe) into an *sk_buff paged fragment*, and the "write" is performed by **in-place crypto decryption** rather than a pipe merge. rxrpc's DATA handler (`rxrpc_input_call_event()`) and RESPONSE handler (`rxrpc_verify_response()`) made a private linear copy of the skb only when `skb_cloned()` was true. A skb that is **not** cloned but still carries externally-owned paged frags (`SKBFL_SHARED_FRAG`, set by `splice()` into a UDP socket via `__ip_append_data`, or a chained `skb_has_frag_list()`) falls through to the zero-copy fast path, which binds the frag pages directly into the AEAD/skcipher scatter-gather list via `skb_to_sgvec()`. Decryption then writes **in place** into those shared pages.

## Walkthrough

The fix's verbatim subject states the bug: *"rxrpc: Also unshare DATA/RESPONSE packets when paged frags are present."* The vulnerable gate only checked `skb_cloned()`:

```c
/* net/rxrpc/call_event.c & conn_event.c (pre-fix, conceptual) */
if (skb_cloned(skb))
    skb = unshare_linear_copy(skb);   /* private copy ONLY when cloned */
/* non-cloned skb with SHARED_FRAG pages falls through to in-place crypto */
skb_to_sgvec(skb, sg, ...);
skcipher_request_set_crypt(req, sg, sg, 8, iv);  /* src == dst: in-place 8-byte STORE */
```

Attack flow (deterministic — no race to lose):

```bash
# 1. pin a read-only page-cache page of the target file into a UDP send buffer
fd=$(open /etc/passwd O_RDONLY)
# splice(fd -> pipe -> udp_socket): __ip_append_data stores it as a paged
# fragment marked SKBFL_SHARED_FRAG (externally owned, still user-referenced)

# 2. send over rxrpc on loopback so the DATA/RESPONSE handler receives the skb
#    skb is NOT cloned -> falls through to the zero-copy in-place decrypt path
```

??? example "Why it is deterministic and the write lands"
    - `skb_to_sgvec()` feeds the pinned frag pages straight into the crypto SGL; rxkad sets `src == dst`, so the decryption output overwrites the page-cache page itself.
    - Because rxkad's cipher is weak/deterministic, the attacker brute-forces key/IV material offline so the in-place decryption emits the exact plaintext bytes they want written into the page cache. This makes it a **deterministic logic flaw**, not a timing race — high reliability, low panic risk.
    - Net effect: an attacker-chosen 8-byte STORE lands directly in the victim file's read-only page-cache page; bypasses all write-permission checks; edit `/etc/passwd` → root.

!!! warning
    The companion **CVE-2026-43284** hits the identical pattern in the xfrm-ESP (IPsec) `esp4`/`esp6` in-place decrypt path and "shares the same sink as Copy Fail", but triggers regardless of whether `algif_aead` is loaded. Dirty Frag and the ESP bug were disclosed together (Hyunwoo Kim / @v4bel, May 2026).

**Relation to Dirty Pipe (the template):** Dirty Pipe (CVE-2022-0847) `splice()`s a page-cache page into a pipe, leaving a `pipe_buffer` with a stale `PIPE_BUF_FLAG_CAN_MERGE` flag; a later `write()` "merges" into the read-only page. Dirty Pipe abused an *uninitialized flag*; Dirty Frag abuses a *missing un-share / ownership check* before in-place crypto in a network receive path. Same sink (overwrite shared page-cache page), different source path.

## Detection

- KASAN/out-of-bounds-write reports (CWE-787) in `net/rxrpc/call_event.c` or `conn_event.c` around `skb_to_sgvec`/skcipher decrypt.
- Unprivileged rxrpc (`AF_RXRPC`) traffic on loopback combined with `splice()`/`sendmsg(MSG_SPLICE_PAGES)` from a read-only fd is anomalous.
- File-integrity monitoring catching in-RAM divergence of sensitive files (page cache vs. on-disk) is the canonical Dirty-Pipe-class detection.

## Mitigation

- Fixed upstream by commit **`aa54b1d27fe0`** (subject "rxrpc: Also unshare DATA/RESPONSE packets when paged frags are present"; backports `3711382a7734`, `3eae0f4f9f72`, `7c504ffab3ef`, `d45179f8795`). The patch widens the un-share gate to also fire on `skb_has_frag_list()` or `skb_has_shared_frag()`, forcing a kernel-private linear copy before any in-place crypto and keeping zero-copy only for genuinely kernel-owned frags (NIC `page_pool` RX, GRO).
- Introduced by `2dc334f1a63a` (2023-06-08). CVSS 7.8 HIGH (`AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`).
- Mitigations: blacklist `rxrpc`/`kafs` where unused; restrict unprivileged `splice`/`vmsplice` into sockets; apply distro updates.

## References

- [CVE-2026-43500 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-43500)
- [rxrpc: Also unshare DATA/RESPONSE packets when paged frags are present (kernel commit)](https://github.com/torvalds/linux/commit/3711382a77342a9a1c3d2e7330dcfc7ea927f568)
- [V4bel/dirtyfrag — PoC and write-up](https://github.com/V4bel/dirtyfrag)
- [The Dirty Pipe Vulnerability — Max Kellermann (CVE-2022-0847)](https://dirtypipe.cm4all.com/)
