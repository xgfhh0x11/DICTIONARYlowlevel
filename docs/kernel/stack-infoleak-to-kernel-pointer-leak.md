# Stack infoleak to kernel-pointer leak (CVE-2016-5244)

> A kernel routine copies a stack-resident struct to userspace without initializing one of its fields, leaking stale kernel-stack bytes — here the trailing `flags` member of `struct rds_info_message` in the RDS subsystem.

## Mechanism

!!! note
    This is an uninitialized-stack-memory information leak. A kernel routine builds a
    fixed-layout structure on its stack and copies it out to userspace, but fails to initialize
    every field (including padding). The invariant violated is: *every byte of a structure
    crossing the kernel→user boundary must be explicitly initialized.* Because the kernel
    per-thread stack is reused across syscalls and not zeroed by default, the uninitialized
    field holds whatever a previous call left there. Even a single leaked byte/field is enough
    to expose kernel data; chained with stack grooming it can leak kernel pointers and defeat
    KASLR. In CVE-2016-5244 the RDS (Reliable Datagram Sockets) info path builds a
    `struct rds_info_message minfo` on the stack and copies it out with its trailing **`flags`**
    member left unset.

## Walkthrough

- File: `net/rds/recv.c`; function: `rds_inc_info_copy`; struct: `struct rds_info_message`
  (local `minfo`); leaking field: `minfo.flags`.
- The fix simply zero-initializes the field before the copy:

```c
minfo.flags = 0;
```

The upstream commit message states: "The last field 'flags' of object 'minfo' is not
initialized. Copying this object out may leak kernel stack data. Assign 0 to it to avoid leak."
Authored by Kangjie Lu, committed by David S. Miller.

A closely related follow-up later fixed the IPv6 variant — `net/rds: Fix info leak in
rds6_inc_info_copy()` — the same class of bug.

!!! warning
    Affected: Linux through 4.6.3; fixed by commit `4116def2337991b39919f3b448326e21c40e0dbb`
    (mainline plus stable backports).

## Detection

Static/dynamic analyzers built for this class find it directly — e.g. UniSan (a compiler
sanitizer for uninitialized-data leaks) and the WOOT'20 work on leaking kernel pointers from
uninitialized stack variables flag structs copied to userspace with uninitialized members.

## Mitigation

- Compiler auto-initialization — `CONFIG_INIT_STACK_ALL_ZERO` /
  `-ftrivial-auto-var-init=zero` — and the structleak plugin (`CONFIG_GCC_PLUGIN_STRUCTLEAK`)
  zero such stack structs generically and would have neutralized this leak.
- The canonical fix is explicit field initialization before the copy.

## References

- [rds: fix an infoleak in rds_inc_info_copy (kernel commit)](https://github.com/torvalds/linux/commit/4116def2337991b39919f3b448326e21c40e0dbb)
- [Exploiting Uses of Uninitialized Stack Variables in Linux Kernels (WOOT'20)](https://sefcom.asu.edu/publications/leak-kptr-woot20.pdf)
