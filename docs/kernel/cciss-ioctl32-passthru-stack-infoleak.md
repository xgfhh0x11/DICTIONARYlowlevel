# cciss_ioctl32_passthru stack infoleak (CVE-2013-2147)

> A compat ioctl handler in the cciss driver returns an uninitialized on-stack struct, leaking stale kernel-stack bytes through a padding hole.

## Mechanism

In `drivers/block/cciss.c` (HP/Compaq Smart Array "cciss" driver), the compat handler `cciss_ioctl32_passthru()` (for `CCISS_PASSTHRU32`) declares a kernel-stack local `IOCTL_Command_struct arg64;`. It populates `arg64` field-by-field via `copy_from_user()` but never zeroes it.

!!! note
    `IOCTL_Command_struct` has a padding hole immediately after `->buf_size` (~2 bytes) that is never written, so stale kernel-stack bytes survive and are copied back to userspace — a kernel stack infoleak. A secondary leak: if any `copy_from_user()` partially fails, those un-copied fields also leak. The cpqarray sibling (`drivers/block/cpqarray.c`, `ida_locked_ioctl()`) was covered by the same CVE.

The fix (commit `58f09e00ae09`, "cciss: info leak in cciss_ioctl32_passthru()", Dan Carpenter) simply adds a `memset`:

```diff
@@ static int cciss_ioctl32_passthru(struct block_device *bdev, fmode_t mode, ...
        int err;
        u32 cp;

+       memset(&arg64, 0, sizeof(arg64));
        err = 0;
        err |=
            copy_from_user(&arg64.LUN_info, &arg32->LUN_info,
```

## Walkthrough

No public PoC exists for this CVE; the reproduction is conceptual, using only the real device paths and ioctl names from the advisory.

1. A 32-bit (compat) process opens a cciss device node under `/dev/cciss/*`.
2. It issues compat ioctl `CCISS_PASSTHRU32`, routed to `cciss_ioctl32_passthru()`.
3. `arg64` is allocated uninitialized; the padding after `buf_size` is never written.
4. The native struct is returned to userspace, disclosing stale kernel-stack bytes. (cpqarray sibling: device `/dev/ida/*`, command `IDAGETPCIINFO`.)

Commit message (verbatim): "The arg64 struct has a hole after ->buf_size which isn't cleared. Or if any of the calls to copy_from_user() fail then that would cause an information leak as well. This was assigned CVE-2013-2147."

## Detection

This is the classic uninitialized-stack / padding-hole leak class; static analyzers and academic tools for detecting kernel stack info leaks flag exactly this pattern (struct copied to userspace with unwritten holes).

## Mitigation

Apply commit `58f09e00...` (in stable 3.2.52 etc.). Affected: RHEL 5 and MRG 2; RHEL 6 not affected. Local read/ioctl access to `/dev/cciss/*` or `/dev/ida/*` is required, so restricting node permissions mitigates. Impact is info-disclosure only.

## References

- [LKML patch — cciss: info leak in cciss_ioctl32_passthru() (Dan Carpenter)](https://lkml.rescloud.iu.edu/1309.1/01985.html)
- [stable ChangeLog-3.2.52 (kernel.org)](https://cdn.kernel.org/pub/linux/kernel/v3.0/ChangeLog-3.2.52)
