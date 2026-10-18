# dmesg_restrict

> `kernel.dmesg_restrict` blocks unprivileged users from reading the kernel log, denying easy access to KASLR/pointer leaks.

## Mechanism

!!! note
    The kernel ring buffer (read via `dmesg(8)`, `syslog(2)`, and `/dev/kmsg`)
    often contains kernel pointers, slab/heap addresses, and oops/WARN output
    useful for defeating KASLR and building exploits. When `dmesg_restrict=0`
    there are no restrictions; when set to `1`, callers must hold `CAP_SYSLOG`
    to read the buffer. The compile-time `CONFIG_SECURITY_DMESG_RESTRICT` sets
    the boot default of the sysctl.

This pairs with [kptr_restrict](kptr-restrict.md) (suppressing raw pointer
printing) as defense-in-depth against info leaks.

## Walkthrough

```sh
sysctl -w kernel.dmesg_restrict=1
sysctl kernel.dmesg_restrict       # -> kernel.dmesg_restrict = 1
```

As an unprivileged user:

```text
$ dmesg
dmesg: read kernel buffer failed: Operation not permitted
```

A process with `CAP_SYSLOG` (or root) still reads it normally.

??? example "kernel.org doc (verbatim)"
    > This toggle indicates whether unprivileged users are prevented from using
    > `dmesg(8)` to view messages from the kernel's log buffer. When
    > `dmesg_restrict` is set to 0 there are no restrictions. When
    > `dmesg_restrict` is set to 1, users must have `CAP_SYSLOG` to use
    > `dmesg(8)`. The kernel config option `CONFIG_SECURITY_DMESG_RESTRICT`
    > sets the default value of `dmesg_restrict`.

## Mitigation

It does not retroactively scrub already-leaked logs and does not stop a process
that legitimately holds `CAP_SYSLOG`. Attackers fall back to other leak
primitives (/proc/kallsyms if
`kptr_restrict` is lax, timing/side channels, or the vuln's own info-leak).
Distro defaults vary (Ubuntu enables it).

## References

- [kernel.rst — Documentation for /proc/sys/kernel/](https://www.kernel.org/doc/Documentation/admin-guide/sysctl/kernel.rst)
