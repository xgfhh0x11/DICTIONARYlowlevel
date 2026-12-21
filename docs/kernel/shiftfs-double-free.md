# shiftfs double free (CVE-2021-3492)

> Ubuntu's out-of-tree shiftfs mishandles a copy fault while passing btrfs ioctls through to the lower filesystem, running its cleanup path twice and double-freeing kernel objects for local privilege escalation.

## Mechanism

!!! note
    The violated invariant is "an error/cleanup path and the success path must not both release the same object." When shiftfs proxies certain btrfs ioctls, it allocates kernel objects (file descriptors / heap buffers via `memdup_user`) and, on a `copy_*_user` fault, invokes its restore/cleanup helper (`shiftfs_btrfs_ioctl_fd_restore`) in error handling — but the main function then runs the same cleanup again. The result is that `kfree`/`__close_fd` execute twice on identical objects: a [double-free](../primitive/double-free.md). A double-free lets an attacker obtain two references to one slab object and, after reallocation, a [use-after-free](../primitive/use-after-free.md)-style controlled overlap.

Because shiftfs is an Ubuntu-specific stacking filesystem that unprivileged users can mount (e.g., inside containers / user namespaces), the vulnerable ioctl path is reachable without root on affected Ubuntu kernels.

## Walkthrough

This was demonstrated at ZDI's Pwn2Own Vancouver 2021 (ZDI-CAN-13562) as a local privilege escalation.

??? example "Conceptual fault-injection shape"
    ```text
    1. Mount shiftfs (reachable from an unprivileged/container context).
    2. Issue a btrfs passthrough ioctl that shiftfs marshals via memdup_user.
    3. Arrange copy_to_user to fault mid-operation (e.g., userfaultfd-backed
       destination) so the error path runs the fd-restore/cleanup helper...
    4. ...and then the main function runs the SAME cleanup again -> double free.
    ```

??? example "Shape of the fix (from the public write-up)"
    ```c
    if (!ret) {        /* success: hand ownership back */
        *b1 = v1;
        *b2 = v2;
    } else {           /* failure: clean up exactly once */
        shiftfs_btrfs_ioctl_fd_restore(cmd, *newfd, arg, v1, v2);
    }
    ```

Logical escalation: the double-freed object is reclaimed with attacker-controlled data and overlapped with a sensitive structure (the public write-up targets a sysctl table to corrupt a function pointer), yielding arbitrary read/write and code execution while bypassing KASLR/SMAP. See [arbitrary-write-primitive](../primitive/arbitrary-write-primitive.md) and [cross-cache-attack](cross-cache-attack.md).

## Detection

- Alert on unprivileged/container processes mounting `shiftfs` and immediately issuing btrfs ioctls — atypical of normal workloads.
- `userfaultfd` usage by untrusted processes is a strong fault-injection signal for double-free/UAF races; log it where unneeded.
- KASAN kernels emit "double-free" / "invalid-free" splats in shiftfs ioctl paths.
- Monitor for kernel slab corruption warnings or oopses clustered to one process/container.

## Mitigation

!!! warning
    Apply Ubuntu's fix: update to linux 5.4.0-72.80 (Focal) / 5.8.0-50.56 (Groovy) or later, per USN-4917-1. The patch ensures the fd-restore cleanup runs exactly once.

- If shiftfs is not required, blacklist/unload the module (`modprobe -r shiftfs`; blacklist it) to remove the attack surface; shiftfs is Ubuntu-specific and absent on 18.04 and on 21.04+.
- Restrict unprivileged user namespaces (`kernel.unprivileged_userns_clone=0`) to limit who can mount it.
- Defense-in-depth: [slab-freelist-hardening](../mitigation/slab-freelist-hardening.md) and freelist randomization raise the cost of weaponizing the double-free.

## References

- [Ubuntu Security — CVE-2021-3492](https://ubuntu.com/security/CVE-2021-3492)
- [Core Research Team — CVE-2021-3492 analysis](https://core-research-team.github.io/2021-08-01/CVE-2021-3492)
- [CVE-2021-3492 — CVE Details](https://www.cvedetails.com/cve/CVE-2021-3492/)
