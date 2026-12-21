# Six-byte cross-cache overflow against cred

> Turn a tiny (6-byte) out-of-bounds write into root by cross-cache-grooming a `struct cred` page adjacent to the vulnerable object and zeroing the low bytes of its `uid` — a leakless, data-only escalation.

## Mechanism

Modern kernels isolate `struct cred` in its own `cred_jar` cache, and a hardened challenge object lives in its own dedicated cache too, so a same-cache overflow from the bug onto a cred is impossible. Both caches, however, ultimately draw order-0 pages from the buddy allocator.

!!! note
    The exploit grooms the page allocator so that a fresh `cred` slab page lands **physically adjacent** to a vulnerable-object page (allocate order-0 pages, free alternating ones to prevent buddy coalescing, then force a new cred slab). A 6-byte overflow is far too small to forge SLUB freelist metadata (defeated by `FREELIST_HARDENED`, randomization, and mid-object freelist pointers), so the *only* useful adjacent target is the privilege fields at the very start of a neighbouring `cred`. `struct cred` begins with the 4-byte `usage` refcount, then `uid`, `gid`. The write sets the first 4 bytes to `1` (a sane refcount, so the cred is not freed) and the next 2 bytes to `0` — zeroing the low half of `uid`. Since real uids are ≤ 65535, that produces uid 0: root.

This is leakless and data-only — no KASLR break, no arbitrary R/W, no ROP, no `commit_creds`. A child task simply observes itself as root.

## Walkthrough

1. Spray `struct cred` by forking many children (`fork`/`clone` → `prepare_creds()` populates `cred_jar`).
2. Groom order-0 pages via `PACKET_TX_RING` / `alloc_pages`; free every other page so the buddy allocator cannot merge them.
3. Force a fresh cred slab page to be carved adjacent to a vulnerable-object page.
4. Trigger the 6-byte overflow from the vulnerable object into the start of the adjacent cred:

```text
cred:  [ usage(4) ][ uid(4) ][ gid(4) ] ...
write:   01 00 00 00  00 00   <-- usage=1, low 2 bytes of uid=0  => uid 0
```

5. The corresponding forked child now has uid 0; `setresuid`/exec a root shell.

Expected result: a child process with uid 0 on a quiescent system, with no info leak required.

## Detection

A child whose `cred->uid` becomes 0 without any `setuid`/`commit_creds` call path, or unexplained cred refcount values, is anomalous; cred fields are a high-value integrity-monitoring target. Bursts of order-0 page grooming plus `PACKET_TX_RING` allocations from an unprivileged task are a coarse signal.

## Mitigation

Pin/randomize cred allocations and guard cred pages (e.g. `SLAB_VIRTUAL`-style page pinning, proposed but not mainline) so freed slab pages cannot be re-typed adjacent to cred; usercopy/integrity checks on cred fields; reducing page-allocator determinism available to unprivileged tasks.

## References

- [Reviving Exploits Against Cred Structs — Six Byte Cross Cache Overflow (Will Liu)](https://www.willsroot.io/2022/08/reviving-exploits-against-cred-struct.html)
- [corCTF 2022 Cache of Castaways writeup (n132)](https://n132.github.io/2024/06/28/Castaways.html)
