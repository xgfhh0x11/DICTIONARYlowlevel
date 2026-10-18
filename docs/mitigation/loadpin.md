# LoadPin

> A Linux Security Module that forces every file the kernel loads (modules, firmware, etc.) to come from a single, immutable read-only "pinned" filesystem.

## Mechanism

!!! note
    LoadPin enforces an **origin invariant**: once the kernel reads its first
    file from a filesystem, *all* subsequent kernel-loaded files must come from
    that **same** filesystem. The pinned root is meant to live on a read-only
    block device (CDROM, or a `dm-verity` volume whose contents are
    cryptographically integrity-checked). The security argument is that if an
    attacker cannot modify the pinned device, they cannot smuggle a malicious
    kernel module or firmware blob through the `kernel_read_file()` path, even
    with the privileges to *request* a load.

LoadPin hooks the kernel's `kernel_read_file` family (the same enumeration in
`include/linux/kernel_read_file.h` that covers `kernel-module`, `firmware`,
`kexec-image`, `kexec-initramfs`, `policy`, `x509-certificate`, etc.). The
first file loaded establishes the pinned filesystem; every later load is
checked against it. Because the device is read-only, the pinned set is
effectively frozen at boot.

LoadPin is complementary to signature-based schemes: you can `exclude`
specific file types from pinning and let
[module signature enforcement](module-signature-enforcement.md) or
`CONFIG_KEXEC_VERIFY_SIG` cover those, while LoadPin guards the rest.

## Walkthrough

Build-time: enable the LSM.

```text
CONFIG_SECURITY_LOADPIN=y
# optional: pin enforcement on by default at boot
CONFIG_SECURITY_LOADPIN_ENFORCE=y
```

Boot-time parameters control behaviour:

```text
loadpin.enforce=1                          # enforce (default when built)
loadpin.exclude=kernel-module,kexec-image  # let other schemes verify these
```

!!! warning
    LoadPin starts pinning at the **first** file it sees. If your early
    userspace loads something off a writable rootfs before the read-only
    device is mounted, that writable filesystem becomes the pinned root and
    the protection is worthless. The pinned filesystem must be read-only
    (e.g. `dm-verity`) for the invariant to hold.

On a mutable filesystem, a sysctl toggles pinning at runtime; reads report
whether pinning is active:

```text
$ cat /proc/sys/kernel/loadpin/enabled
1
```

??? example "Verifying the pinned origin"
    Kernel messages confirm where the pin was established and reject
    off-device loads:

    ```text
    $ dmesg | grep -i loadpin
    LoadPin: ready to pin (currently enforcing)
    LoadPin: dm-verity root device ...
    LoadPin: kernel-module denied obtaining 'evil.ko' ...
    ```

    The exact strings vary by kernel version; the key is that a denied load
    means the file did not originate from the pinned filesystem.

## Detection

Check that the LSM is active and enforcing: `CONFIG_SECURITY_LOADPIN` in the
running config, `loadpin` present in `/sys/kernel/security/lsm`, and
`/proc/sys/kernel/loadpin/enabled` reading `1`. Denied loads are logged via
`dmesg`.

## Mitigation

LoadPin is itself a mitigation. It pairs naturally with
[module signature enforcement](module-signature-enforcement.md) (sign the
modules you do allow) and with kernel lockdown. Use `loadpin.exclude` only for
file types already covered by an independent verification mechanism.

## References

- [LoadPin — The Linux Kernel documentation](https://docs.kernel.org/admin-guide/LSM/LoadPin.html)
