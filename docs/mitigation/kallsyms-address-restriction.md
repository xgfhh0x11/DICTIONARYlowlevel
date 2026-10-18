# kallsyms address restriction

> Gate the runtime addresses exported by `/proc/kallsyms` (and `/proc/modules`) behind `CAP_SYSLOG` and `kptr_restrict`, so unprivileged readers see symbol names with their addresses zeroed.

## Mechanism

!!! note "Why it works"
    `/proc/kallsyms` lists every kernel and module symbol with its **live virtual
    address** in the form `<address> <type> <name>`. Because KASLR randomizes the
    kernel text base only once per boot, one true symbol address recovers the
    whole slide and locates privesc gadgets like `commit_creds` /
    `prepare_kernel_cred`. Exporting raw addresses to any user therefore defeats
    KASLR entirely.

    kallsyms address restriction enforces the invariant *the symbol→address map
    is privileged; an unprivileged reader may see names but must see address `0`.*
    The addresses are printed with the `%pK` specifier and the visibility
    predicate `kallsyms_show_value(cred)`, which combines `kernel.kptr_restrict`
    with the caller's capabilities:

    - `kptr_restrict = 0`: a non-root reader gets `0`, but root sees real
      addresses (default on many distros, since names must remain readable).
    - `kptr_restrict = 1`: addresses shown only to callers with `CAP_SYSLOG`.
    - `kptr_restrict = 2`: addresses zeroed for everyone, including root.

    Crucially the predicate is evaluated at **`read()` time against the reading
    task's credentials**, not at `open()`, so you cannot open the file as root
    and hand the descriptor to an unprivileged process to leak addresses. The
    same `kallsyms_show_value()` gate covers `/proc/modules` and several other
    symbol-bearing interfaces.

## Walkthrough

**1. Compare privileged vs unprivileged reads.**

```text
$ id -u
1000
$ cat /proc/sys/kernel/kptr_restrict
1
$ grep -E ' (commit_creds|prepare_kernel_cred)$' /proc/kallsyms
0000000000000000 T commit_creds
0000000000000000 T prepare_kernel_cred

$ sudo grep -E ' (commit_creds|prepare_kernel_cred)$' /proc/kallsyms
ffffffff8a0b1d40 T commit_creds
ffffffff8a0b1a90 T prepare_kernel_cred
```

The line format is three space-separated fields: `<address> <type> <name>`. Only
the address column is redacted; symbol **names** remain visible so module tools
keep working.

**2. The same restriction applies to `/proc/modules`.**

```text
$ cat /proc/modules | head -1            # unprivileged
nf_tables 327680 1 - Live 0x0000000000000000

$ sudo head -1 /proc/modules             # privileged
nf_tables 327680 1 - Live 0xffffffffc0a31000
```

**3. Tighten the gate.** Address restriction is driven by `kptr_restrict`:

```text
$ sudo sysctl -w kernel.kptr_restrict=1   # require CAP_SYSLOG to see addresses
$ sudo sysctl -w kernel.kptr_restrict=2   # zero addresses for everyone
```

!!! warning "Restriction is on addresses, not existence"
    Symbol **names** stay readable at every level, so the presence of a function
    is never hidden — only its location. A process holding `CAP_SYSLOG`
    (value `1`) still obtains real addresses, and unrelated leak primitives or
    side channels can recover the slide regardless of this setting.

## Detection

Observe whether the address column of `/proc/kallsyms` and `/proc/modules` reads
`0` for unprivileged callers, and check `sysctl kernel.kptr_restrict`. Hardening
baselines commonly require `kptr_restrict >= 1`.

## Mitigation

(*Residual risk / bypass.*) This only protects the `kallsyms`/`modules` symbol
interfaces. The slide can still be recovered through other address-leaking
`%pK`/`%px` sinks, `dmesg`, `perf` symbolization, BPF, or microarchitectural
KASLR oracles such as
../kernel/entrybleed-kpti-kaslr-bypass.md;
see also ../kernel/proc-kallsyms-symbol-address-leak.md.
It is the kallsyms-specific application of the broader
[kptr-restrict](kptr-restrict.md) policy.

## References

- proc_kallsyms(5) — Linux manual page. — <https://man7.org/linux/man-pages/man5/proc_kallsyms.5.html>
- The Linux Kernel documentation. *Documentation for /proc/sys/kernel/ — kptr_restrict.* — <https://docs.kernel.org/admin-guide/sysctl/kernel.html>
