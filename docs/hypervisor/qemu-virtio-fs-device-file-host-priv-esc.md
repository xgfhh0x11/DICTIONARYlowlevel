# QEMU virtio-fs device-file host priv-esc (CVE-2020-35517)

> virtiofsd failed to prevent opening special files in the shared directory, letting a privileged guest open a host device node and gain read/write access to the underlying host device.

## Mechanism

!!! note "Why the boundary breaks"
    The virtiofsd daemon (`tools/virtiofsd/passthrough_ll.c`) should treat
    entries in the shared tree as opaque regular files and directories only. The
    crossed invariant: *the shared-fs daemon must never `open()` a special file
    (character/block device node, etc.) on behalf of the guest*. The `FUSE_OPEN`
    path (`lo_open()`/`lo_create()`) lacked a file-type check, so virtiofsd would
    open a device-special node placed in the shared directory, giving the guest
    direct host device I/O — a guest-to-host privilege escalation. Note: a normal
    guest userspace cannot reach this (the guest kernel handles special files
    locally); it requires a modified/tampered guest-side FUSE client.

## Walkthrough

Conceptual, from the public advisory and patch series.

1. Host shares a directory to the guest via virtio-fs/virtiofsd.
2. A privileged guest with a tampered guest FUSE client crafts a `FUSE_OPEN`
   targeting a device-special file present in the shared directory.
3. virtiofsd opens the host device node directly → guest gains host device r/w.

## Detection

- **Host-side:** virtiofsd opening device nodes / non-regular files under the
  shared dir; audit `open()` on character/block devices by the virtiofsd process.
- **Behavioral:** Presence of device-special files in a shared directory and
  guest FUSE_OPEN against them is anomalous.

## Mitigation

- **Patch:** Apply Stefan Hajnoczi's series (v3, 2021-01-27) adding
  `lo_inode_open()` that opens via `/proc/self/fd/` with `O_NOFOLLOW` and returns
  `-EBADF` unless the inode is `S_ISREG` or `S_ISDIR`, rejecting device nodes and
  symlinks.
- **Hardening:** Run virtiofsd in a sandbox; never populate a shared directory
  with device-special files; use a dedicated, minimally-privileged share.

## References

- [oss-security — CVE-2020-35517](https://www.openwall.com/lists/oss-security/2021/01/22/1)
- [qemu-devel v3 patch (Patchwork)](https://patchwork.kernel.org/project/qemu-devel/patch/20210127112131.308451-1-stefanha@redhat.com/)
