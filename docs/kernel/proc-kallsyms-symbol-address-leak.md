# /proc/kallsyms symbol address leak

> Read kernel symbol runtime addresses from `/proc/kallsyms` to recover the per-boot KASLR slide and locate privesc gadgets like `commit_creds`.

## Mechanism

!!! note
    `/proc/kallsyms` exports every kernel symbol together with its **runtime virtual
    address**. KASLR randomizes the kernel text base only **once at boot**, so a single
    leaked symbol address discloses the whole slide:
    `slide = leaked_addr − known_base_address`. Once you know one real address, every
    other symbol is derandomized.

Addresses are printed with the `%pK` format specifier, which is gated by the
`kernel.kptr_restrict` sysctl. The check is evaluated at **read() time, not open()
time**, so a privilege change between `open()` and `read()` does not leak the address.
The underlying predicate is `kallsyms_show_value(cred)` — the same gate used by
`/proc/modules`.

## Walkthrough

Find the classic privesc gadgets:

```console
$ grep prepare_kernel_cred /proc/kallsyms | head -1
84056fec T prepare_kernel_cred
$ cat /proc/kallsyms | grep commit_creds
```

The line format is three space-separated fields: `<address> <type> <name>`
(16 hex digits on 64-bit; `type` is an `nm`-style char, e.g. `T` = global text,
`r` = read-only data).

When `kptr_restrict` zeroes the values for an unprivileged reader, the same symbol reads
back as all zeros:

```console
$ cat /proc/sys/kernel/kptr_restrict
1
$ grep prepare_kernel_cred /proc/kallsyms | head -1
00000000 T prepare_kernel_cred
```

On systems that export the symbol table (`__ksymtab_*`) entries, the real address is the
ksymtab entry address plus its stored relative offset — e.g. a KASLR-on read on a CTF
kernel:

```console
$ cat /proc/kallsyms | grep ksymtab_commit_creds
ffffffffb7f87d90 r __ksymtab_commit_creds
```

!!! warning
    Even when addresses are zeroed, kallsyms entries remain **sorted by address**, which
    can still leak relative symbol ordering. The leak is only useful if you can read it as
    root or via a setuid/helper context — combine with another bug if you are unprivileged.

## Detection

`kallsyms_show_value()` is reached on every read; auditing tools watch for unprivileged
processes reading `/proc/kallsyms` and getting non-zero values, which implies
`kptr_restrict=0`.

## Mitigation

Set `kernel.kptr_restrict`:

- `0` (default): pointer is hashed before printing (`%p`-equivalent).
- `1`: `%pK` pointers are replaced with zeros unless the reader has `CAP_SYSLOG` and
  effective uid/gid == real uid/gid.
- `2`: pointers are zeroed regardless of privilege.

Ubuntu ships `kernel.kptr_restrict=1` by default. Pair with `kernel.dmesg_restrict=1`
to close the analogous `dmesg` leak.

## References

- [Kernel sysctls — kptr_restrict (kernel.org)](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html)
- [kptr_restrict – Finding kernel symbols for shell code (~ryiron)](https://ryiron.wordpress.com/2013/09/05/kptr_restrict-finding-kernel-symbols-for-shell-code/)
- [Learning Linux Kernel Exploitation - Part 3 (Midas)](https://lkmidas.github.io/posts/20210205-linux-kernel-pwn-part-3/)
- [Kernel protections (Ubuntu security documentation)](https://documentation.ubuntu.com/security/security-features/kernel-protections/)
