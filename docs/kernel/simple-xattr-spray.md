# simple_xattr spray

> Spray persistent, attacker-sized `simple_xattr` objects by setting extended attributes on tmpfs files; unlike plain `setxattr`, these stay resident and double as a memory-disclosure oracle.

## Mechanism

On tmpfs/shmem (and cgroupfs), extended attributes are stored in kernel `struct simple_xattr` objects kept in a red-black tree on the inode. Each `setxattr()` on a tmpfs file allocates one object sized to hold the value inline (`kmalloc(header + value_size)`), and — crucially — the object **persists** until the attribute is removed.

!!! note
    Persistence is what distinguishes this from the transient plain-`setxattr` spray: the controlled allocation stays alive, so it can permanently occupy a freed slot or reclaim a UAF'd page. Choosing `value_size` steers the object into a chosen `kmalloc-N` cache, or — above the largest slab — into the page allocator (e.g. ~8192-byte value + ~40-byte header → order-2 / 16 KB pages). It is reachable unprivileged (no `CAP_SYS_ADMIN`) inside a fresh user namespace.

## Walkthrough

```c
char val[1024];                          // value_size selects the target cache
memset(val, 0x41, sizeof(val));
int fd = open("/dev/shm/groom", O_CREAT|O_RDWR, 0600);   // tmpfs
for (int i = 0; i < 2048; i++) {
    char name[32]; sprintf(name, "user.groom_%d", i);     // unique names
    fsetxattr(fd, name, val, sizeof(val), 0);             // persistent simple_xattr
}
// free sparse holes as landing sites:
for (int i = 0; i < 2048; i += 170) { char n[32]; sprintf(n,"user.groom_%d",i); fremovexattr(fd,n); }
```

Expected result: ~2048 resident, controlled-size objects with holes punched at intervals for reclaim.

??? example "Leak / corruption oracle"
    The value length is stored in an inline `size` field. Corrupting it (e.g. 8192 → 65536) makes `getxattr()` **over-read** adjacent memory; a too-small user buffer instead returns `ERANGE`, so the same call doubles as a corruption-detection oracle. The inline `rb_node` pointers also expose kernel addresses of neighbouring tree nodes.

## Mitigation

`RANDOM_KMALLOC_CACHES`/`SLAB_BUCKETS` separate spray sites from victims; xattr quotas and value-size limits cap reachable caches; restricting unprivileged user namespaces removes the unprivileged path.

## References

- [A Race Within A Race: Exploiting CVE-2025-38617 in Linux Packet Sockets (calif.io)](https://blog.calif.io/p/a-race-within-a-race-exploiting-cve)
