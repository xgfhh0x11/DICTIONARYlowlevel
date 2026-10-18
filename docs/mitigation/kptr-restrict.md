# kptr_restrict

> A sysctl that redacts kernel pointers printed via the `%pK` format specifier (to `0`), denying unprivileged userspace the address leaks that derandomize KASLR.

## Mechanism

!!! note "Why it works"
    KASLR only helps while the kernel's per-boot text/heap base stays secret. A
    single leaked kernel pointer reveals the slide
    (`slide = leaked_addr − known_base`) and derandomizes everything. Many kernel
    interfaces historically printed raw pointers into `/proc`, `/sys`, and
    `dmesg`, handing that secret to any unprivileged reader.

    `kptr_restrict` closes the leak at the **formatting layer**. The kernel's
    `vsnprintf` implements a dedicated conversion, `%pK`, whose output is gated by
    the `kernel.kptr_restrict` sysctl and the caller's credentials. The invariant
    it restores: *a kernel virtual address is a privileged secret, so an
    unprivileged consumer of a `%pK` field must receive `0`, never the real
    pointer.* The decision is made when the value is rendered, against the reading
    task's `cred`, so it cannot be defeated by leaking through a file descriptor
    opened earlier with different privileges.

    `%pK` is opt-in per call site: only fields a developer marked with `%pK`
    (e.g. `/proc/kallsyms`, `/proc/modules`) are covered. Plain `%p` is hashed
    (see [hashed-kernel-pointers](hashed-kernel-pointers.md)); `%px` is always raw.

## Walkthrough

**1. Read and set the current policy.** Three values are defined:

```text
# 0 = no restriction (the address is hashed before printing, like %p)
# 1 = %pK prints 0 unless caller has CAP_SYSLOG and euid==ruid, egid==rgid
# 2 = %pK prints 0 for everyone, regardless of privilege

$ cat /proc/sys/kernel/kptr_restrict
1

$ sudo sysctl -w kernel.kptr_restrict=1
kernel.kptr_restrict = 1

# persist across reboots:
$ echo 'kernel.kptr_restrict = 1' | sudo tee /etc/sysctl.d/10-kptr.conf
```

**2. Observe the effect on a `%pK` field.** `/proc/kallsyms` prints symbol
addresses with `%pK`, so unprivileged reads are zeroed:

```text
$ id -u
1000
$ cat /proc/sys/kernel/kptr_restrict
1
$ grep ' commit_creds$' /proc/kallsyms
0000000000000000 T commit_creds

$ sudo grep ' commit_creds$' /proc/kallsyms
ffffffff8a0b1d40 T commit_creds
```

??? example "kptr_restrict=2 zeroes the address even for root"
    ```text
    $ sudo sysctl -w kernel.kptr_restrict=2
    kernel.kptr_restrict = 2
    $ sudo grep ' commit_creds$' /proc/kallsyms
    0000000000000000 T commit_creds
    ```

!!! warning "It only covers `%pK`, evaluated at read time"
    `kptr_restrict` does nothing for raw `%px`, for direct memory disclosure
    bugs, or for side-channel KASLR breaks (e.g. EntryBleed). The credential
    check uses the **reading** task's `cred` at `read()` time, so privilege
    transitions between `open()` and `read()` do not widen the leak — but a
    process that legitimately has `CAP_SYSLOG` still sees real pointers at
    value `1`.

## Detection

State is observable operationally: `sysctl kernel.kptr_restrict` and whether
`%pK` fields such as `/proc/kallsyms` and `/proc/modules` render `0` for
unprivileged callers. Many hardening baselines (CIS) require value `1` or `2`.

## Mitigation

(*Residual risk / bypass.*) The mitigation is scoped to `%pK` output paths.
Attackers route around it with direct read primitives, `%px`/debug interfaces,
`dmesg` (combine with [dmesg-restrict](dmesg-restrict.md)), `perf`, or
microarchitectural KASLR oracles such as
../kernel/entrybleed-kpti-kaslr-bypass.md.
It complements but does not replace
[kallsyms-address-restriction](kallsyms-address-restriction.md).

## References

- The Linux Kernel documentation. *Documentation for /proc/sys/kernel/ — kptr_restrict.* — <https://docs.kernel.org/admin-guide/sysctl/kernel.html>
- proc(5) — Linux manual page. — <https://man7.org/linux/man-pages/man5/proc.5.html>
