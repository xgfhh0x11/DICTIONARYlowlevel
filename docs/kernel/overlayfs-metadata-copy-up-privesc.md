# OverlayFS metadata copy-up privesc (CVE-2023-0386)

> A missing user-namespace ownership check in OverlayFS copy-up lets an unprivileged user smuggle a root-owned setuid binary from a FUSE lower layer onto a normal upper filesystem, then execute it for root.

## Mechanism

!!! note
    During copy-up, OverlayFS must reproduce the lower file's `uid`/`gid` and mode on the upper
    inode. The flaw: the copy-up path did **not** verify that the lower file's owner UID/GID are
    actually *mapped in the caller's user namespace* before preserving them. So a file presented
    as owned by `root:root` with the setuid bit — served from an attacker-controlled FUSE mount
    where the attacker can claim any ownership — is copied up with its `uid 0` and setuid bit
    intact onto a real (e.g. ext4/tmpfs) upper layer the attacker can later execute.

The breaking invariant: a non-root user must not be able to *create* a root-owned setuid file
on a real filesystem. The fix adds the guard the original code lacked:

```c
/* upper inode must be owned by IDs mapped in the caller's userns */
if (!kuid_has_mapping(current_user_ns(), ctx.stat.uid) ||
    !kgid_has_mapping(current_user_ns(), ctx.stat.gid))
    /* reject copy-up */
```

## Walkthrough

The Datadog PoC chains FUSE + user/mount namespaces so an unprivileged user can mount the
overlay and force a setuid copy-up:

1. Build a directory tree under e.g. `/tmp/ovlcap` (lower / upper / work / merge).
2. Start a **FUSE filesystem** that serves one file: a setuid (`mode 04755`) executable it
   reports as owned by `root:root`.
3. `unshare --user --map-user 0 --mount` to get a user+mount namespace where unprivileged
   overlay mounts are permitted.
4. Mount an overlay with the **FUSE dir as `lowerdir`** and a normal writable dir as `upperdir`.
5. Touch / access the file through `merge/` to force **copy-up** of the root-owned setuid
   binary into the real upper directory.
6. Leave the namespace and run the now-real setuid-root binary, which spawns a root shell.

```sh
$ ./poc                 # Datadog static PoC: builds tree, FUSE, unshare+mount, runs suid
# id
uid=0(root) gid=0(root) groups=0(root)
```

??? example "What the PoC binary does (from its README)"
    ```
    1. creates folders tree under /tmp/ovlcap
    2. starts FUSE filesystem which serves an suid executable
    3. calls unshare with mount overlay command and copy of the lower suid executable
    4. runs the suid executable to spawn a root shell
    ```

!!! warning
    Affects mainline Linux 5.11 through 6.1.8 (fixed in 6.2 and stable backports) — unlike the
    Ubuntu-only GameOverlay CVEs, this is an upstream bug. It needs unprivileged user namespaces
    and unprivileged FUSE (or another lower source that can present forged ownership). CISA added
    CVE-2023-0386 to its KEV catalog after observed in-the-wild exploitation.

## Detection

Watch for a setuid binary appearing in a world-writable / overlay upperdir followed by a
non-root process executing it and succeeding at `setuid(0)`. FUSE mounts combined with
`unshare(CLONE_NEWUSER)` and overlay mounts by non-root is the tell.

## Mitigation

- Patch to >= 6.2 / stable backports (adds the `kuid_has_mapping`/`kgid_has_mapping` check).
- Disable unprivileged user namespaces (`kernel.unprivileged_userns_clone=0`) and/or restrict
  unprivileged FUSE to remove the lower-layer forgery surface.

See also [OverlayFS GameOverlay privesc](overlayfs-gameoverlay-privesc.md) and
[OverlayFS userns capability privesc](overlayfs-userns-capability-privesc.md).

## References

- [The OverlayFS vulnerability CVE-2023-0386 (Datadog Security Labs)](https://securitylabs.datadoghq.com/articles/overlayfs-cve-2023-0386/)
- [DataDog/security-labs-pocs: overlayfs-cve-2023-0386](https://github.com/DataDog/security-labs-pocs/tree/main/proof-of-concept-exploits/overlayfs-cve-2023-0386)
- [CVE-2023-0386 OverlayFS privilege escalation (Armis)](https://www.armis.com/threat-alert/linux-kernel-overlayfs-privilege-escalation-vulnerability/)
