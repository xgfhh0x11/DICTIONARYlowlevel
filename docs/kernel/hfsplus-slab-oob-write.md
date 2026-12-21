# hfsplus slab OOB write (CVE-2025-0927)

> A missing bounds check in the HFS+ B-tree key-reading path lets a crafted, mounted HFS+ image write an attacker-controlled key past a `kmalloc-1k` slab buffer — a slab out-of-bounds write reachable via desktop automount.

## Mechanism

HFS+ stores catalog/attribute records in on-disk B-tree nodes. When the kernel reads a record key it copies a length taken from the on-disk node into a fixed-size kernel buffer, but never validates that length against the buffer it allocated.

!!! note
    `hfs_find_init()` allocates the key buffer as `kmalloc(tree->max_key_len * 2 + 4, GFP_KERNEL)`. For the attribute B-tree `max_key_len = 0x10a`, giving a `0x218`-byte allocation that lands in **kmalloc-1k**. `hfs_bnode_read_key()` (in `fs/hfsplus/bnode.c`) then reads the per-record key length straight from the node (`key_len = hfs_bnode_read_u16(node, off) + 2`) and copies that many bytes. Nothing clamps the record's u16 key length to `max_key_len`, so an oversized on-disk value overflows the slab object.

!!! warning
    The trigger is a *mounted filesystem image*. The interesting exposure is desktop **automount**: udisks2 + polkit let a console user mount removable media without explicitly holding `CAP_SYS_ADMIN` in the initial namespace.

## Walkthrough

Reported by Attila Szász (disclosed via SSD), with a working PoC on Ubuntu 22.04 (kernel 6.5.0-18-generic):

1. Craft an HFS+ image; set the attribute B-tree root to null to bypass the `__hfs_brec_find` checks.
2. Craft a node whose record key-length field exceeds the `0x218`-byte allocation.
3. Mount the image (or insert media so automount mounts it). During attribute insertion, `hfs_brec_insert` → `hfs_bnode_read_key()` copies the oversized key, overflowing the kmalloc-1k object.

The overflow is the primitive; turning it into LPE follows standard slab-overflow exploitation (e.g. cross-cache against a victim object — SSD discusses `kmalloc-cg-1k`).

## Detection

KASAN reports a slab-out-of-bounds write in `hfs_bnode_read_key`/`hfs_bnode_read`. At policy level, automount of an untrusted HFS+ image is the observable event.

## Mitigation

Upstream initially *rejected* a CVE ("corrupt-image filesystem bugs are not a CVE for filesystems only mountable by `CAP_SYS_ADMIN` in the initial userns"), but distros patched anyway because of automount. Ubuntu fixes include noble 6.8.0-54.56, jammy 5.15.0-133.144, focal 5.4.0-208.228, bionic 4.15.0-234.246. Without a patch: blocklist the `hfsplus`/`hfs` modules and restrict udisks2/polkit automount to an allow-list.

## References

- [SSD Advisory — Linux Kernel hfsplus Slab Out-of-Bounds Write](https://ssd-disclosure.com/ssd-advisory-linux-kernel-hfsplus-slab-out-of-bounds-write/)
- [Ubuntu Security — CVE-2025-0927](https://ubuntu.com/security/CVE-2025-0927)
- [oss-security thread (seclists)](https://seclists.org/oss-sec/2025/q2/197)
