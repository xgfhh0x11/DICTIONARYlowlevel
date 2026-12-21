# netfilter xt_compat heap OOB null-byte write (CVE-2021-22555)

> A 15-year-old heap OOB write in the x_tables 32→64-bit compat path lets a local user zero a few bytes past a heap allocation, escalated to full kernel code execution ("turning \x00\x00 into $10000").

## Mechanism

!!! note
    The x_tables compat layer converts 32-bit userspace rule structures into their
    64-bit kernel form. The invariant is that any bytes written during conversion must
    fit inside the allocation sized for the converted entry. The padding zero-fill writes
    at an offset that was never accounted for in the allocation.

In `xt_compat_target_from_user()` (`net/netfilter/x_tables.c`):

```c
pad = XT_ALIGN(target->targetsize) - target->targetsize;
if (pad > 0)
        memset(t->data + target->targetsize, 0, pad);
```

The `memset` writes at offset `target->targetsize`, which is not included in the
allocation size. For a non-8-byte-aligned target (e.g. `NFLOG`), the zero-fill spills
past the buffer — a controlled OOB **zero-write** (reaching up to ~`0x4C` bytes past
bounds per the writeup). Present since v2.6.19-rc1; affects kernels up to and including
5.11.

## Walkthrough

Reached through `IPT_SO_SET_REPLACE` / `IP6T_SO_SET_REPLACE` (setsockopt on a raw
iptables socket), available unprivileged via user namespaces.

Andy Nguyen's public exploitation chain:

1. Spray `struct msg_msg` objects with `msgsnd()` (GFP_KERNEL_ACCOUNT) to groom the
   slab around the victim.
2. Use the OOB zero-write to corrupt an adjacent `struct msg_msg.next`
   (`mlist.next`) pointer, producing a use-after-free / dangling dual reference.
3. Reclaim the freed memory with `struct pipe_buffer` objects to leak kernel
   addresses.
4. Hijack a function pointer via `struct pipe_buf_operations->release` to gain kernel
   code execution; used to break kCTF Kubernetes pod isolation (bounty $10,000).

!!! warning
    The write value is fixed (zero bytes) — the craft is in placing a pointer's low
    byte(s) exactly at the overflow offset so zeroing them yields a useful mis-pointed
    object.

## Detection

- KASAN slab-out-of-bounds write in `xt_compat_target_from_user()`.
- 32-bit-compat iptables `SET_REPLACE` from an unprivileged process is anomalous.

## Mitigation

- Fixed by commit `b29c457a6511435960115c0f548c4360d5f4801d`, which removes the padding
  zero-fill from the x_tables compat path.
- Restrict unprivileged user namespaces; disable the compat netfilter path where not
  needed.

## References

- [CVE-2021-22555: Turning \x00\x00 into $10000 (Andy Nguyen, Google security-research)](https://google.github.io/security-research/pocs/linux/cve-2021-22555/writeup.html)
- [Kernel fix commit b29c457a6511 (x_tables.c)](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/net/netfilter/x_tables.c?id=b29c457a6511435960115c0f548c4360d5f4801d)
