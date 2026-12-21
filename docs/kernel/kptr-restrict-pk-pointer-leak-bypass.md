# kptr_restrict / %pK pointer leak bypass

> Abuse the credential- and context-sensitive logic of the `%pK` format specifier so that a kernel pointer printed under `kptr_restrict=1` is shown to you in clear instead of being zeroed.

## Mechanism

The kernel prints pointers through `vsnprintf`. Two specifiers matter for leaks: `%p`, which since 4.15 prints a *hashed* (per-boot randomized) pointer, and `%pK` ("restricted pointer"), which is supposed to expose the *real* address only to suitably privileged readers. The gate for `%pK` is the `kptr_restrict` sysctl, evaluated in `lib/vsprintf.c:restricted_pointer()`.

!!! note
    The invariant the kernel *tries* to enforce is "a real kernel pointer reaches userspace only if the reader holds `CAP_SYSLOG` and is running with the same uid/gid it was launched with." The classic bypass exploits the fact that this check is made at **read/print time**, not at **open time**, and only in `kptr_restrict=1`. The relevant logic is:

    ```c
    switch (kptr_restrict) {
    case 0:
        /* Handle as %p, hash and do _not_ leak addresses. */
        return default_pointer(buf, end, ptr, spec);
    case 1: {
        const struct cred *cred;
        /* kptr_restrict==1 cannot be used in IRQ context ... */
        if (in_hardirq() || in_serving_softirq() || in_nmi()) {
            ...
            return error_string(buf, end, "pK-error", spec);
        }
        cred = current_cred();
        if (!has_capability_noaudit(current, CAP_SYSLOG) ||
            !uid_eq(cred->euid, cred->uid) ||
            !gid_eq(cred->egid, cred->gid))
            ptr = NULL;
        break;
    }
    case 2:
    default:
        /* Always print 0's for %pK */
        ptr = NULL;
        break;
    }
    ```

    So the *bypass* is really a configuration/operational mistake, not a code defect:

    - `kptr_restrict=0` (the kernel default) doesn't restrict `%pK` at all — it falls through to `%p` hashing, and any `%pK` site that predates pointer hashing, or any plain `%lx`/`%px` print, leaks a real address.
    - `kptr_restrict=1` zeroes the pointer *only when the reader lacks `CAP_SYSLOG` or has mismatched real/effective ids*. A privileged, non-setuid reader still gets the true value. The comment in-tree spells out why the check is at read time: a binary could `open()` a `%pK` file, then drop into a setuid wrapper before `read()`, so the kernel re-checks credentials at print time.
    - `kptr_restrict=2` is the only value that unconditionally zeroes `%pK`.

    Crucially, `%pK` is one specifier among many. Many leak sinks (`/proc/kallsyms`, `dmesg`, `/sys/kernel/...`, slab debug files, `/proc/*/stack`) are governed by **other** toggles (`dmesg_restrict`, `perf_event_paranoid`, `/proc/sys/kernel/kallsyms` perms) — so "the address is `0000000000000000` under `%pK`" does not mean the address is unreachable by another path.

## Walkthrough

Inspect the current policy and demonstrate the difference between values.

```console
$ cat /proc/sys/kernel/kptr_restrict
1
$ id
uid=1000(user) gid=1000(user) groups=1000(user)
```

A `%pK` sink such as `/proc/kallsyms` (which prints symbol addresses with `%pK`) zeroes addresses for an unprivileged reader under `kptr_restrict=1`:

```console
$ head -n 3 /proc/kallsyms
0000000000000000 T startup_64
0000000000000000 T secondary_startup_64
0000000000000000 T __pfx_secondary_startup_64
```

The same file read by a process holding `CAP_SYSLOG` with matching real/effective ids returns the real addresses, because `has_capability_noaudit(current, CAP_SYSLOG)` passes and `uid_eq(euid,uid)` holds:

```console
# capsh --caps="cap_syslog+eip" -- -c 'head -n 1 /proc/kallsyms'
ffffffff81000000 T startup_64
```

!!! warning
    Holding `CAP_SYSLOG` but having dropped to it via a setuid program does **not** leak: the `!uid_eq(cred->euid, cred->uid)` clause fires when effective and real ids differ, so the pointer is forced to `NULL`. This is the "open-then-elevate" defense, and it is also why a careless `kptr_restrict=1` deployment is *not* a real protection against a local process that simply has `CAP_SYSLOG` outright (e.g. many container/service accounts).

The most common practical "bypass" is that the box is left at the upstream default `0`:

```console
$ cat /proc/sys/kernel/kptr_restrict
0
$ grep ' commit_creds$' /proc/kallsyms
ffffffff810c8e40 T commit_creds
```

Here the `%pK` path delegates to `%p` hashing, but `/proc/kallsyms` is also subject to its own permission check; if `kptr_restrict=0` and the file is readable, real addresses come out directly. This single leaked symbol defeats KASLR: subtract the known offset of `commit_creds` from the leaked value to recover the kernel base (see [proc-kallsyms-symbol-address-leak](proc-kallsyms-symbol-address-leak.md)).

To raise privilege of the leak only (not the data), set:

```console
# sysctl -w kernel.kptr_restrict=2
# sysctl -w kernel.dmesg_restrict=1
```

!!! warning
    `%pK` covers only the sites that *use* `%pK`. Pointer leaks frequently come from code that still prints with `%lx`/`%px`, from `dmesg` (gated by `dmesg_restrict`, see [dmesg-kernel-log-buffer-pointer-leak](dmesg-kernel-log-buffer-pointer-leak.md)), or from uninitialized-memory infoleaks. Setting `kptr_restrict=2` closes the `%pK` channel but is not a general anti-KASLR measure on its own.

## Detection

- Audit for `kptr_restrict` and `dmesg_restrict` both being non-zero in hardening baselines; `kptr_restrict=0` is the upstream default and should be flagged.
- Monitor unprivileged processes reading `/proc/kallsyms`, `/proc/<pid>/stack`, and slab debug files; a value other than all-zeros returned to a non-`CAP_SYSLOG` task indicates a misconfiguration or a non-`%pK` leak path.
- The `restricted_pointer()` path emits `pK-error` when `%pK` is (incorrectly) used in hard IRQ / softirq / NMI context — its appearance in logs flags a buggy print site.

## Mitigation

- Set `kernel.kptr_restrict=2` and `kernel.dmesg_restrict=1`; remove world-read on files that expose `%pK`.
- Treat `CAP_SYSLOG` as a sensitive capability: granting it to a service account effectively re-enables real-pointer reads under `kptr_restrict=1`.
- Rely on the per-boot pointer hashing of `%p` (since 4.15) rather than `%pK` for new code, and never print addresses with `%px`/`%lx` in reachable sinks. Combine with KASLR so a single leaked address does not trivially map the whole image.

## References

- [Documentation/admin-guide/sysctl/kernel.rst — kptr_restrict / dmesg_restrict (kernel.org)](https://www.kernel.org/doc/html/latest/admin-guide/sysctl/kernel.html)
- [lib/vsprintf.c — restricted_pointer() (torvalds/linux)](https://raw.githubusercontent.com/torvalds/linux/master/lib/vsprintf.c)
