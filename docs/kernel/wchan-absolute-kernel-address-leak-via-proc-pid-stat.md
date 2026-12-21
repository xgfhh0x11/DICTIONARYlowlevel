# wchan absolute kernel address leak via /proc/PID/stat

> Before the 2015 hardening, the `wchan` field of `/proc/PID/stat` printed the raw kernel address a task was sleeping at, trivially leaking the KASLR slide to any unprivileged user.

## Mechanism

!!! note "Why a sleeping address defeats KASLR"
    When a task blocks, the scheduler records the kernel text address it is sleeping
    in. The `/proc/PID/stat` pseudo-file historically exposed this as the `wchan`
    field by calling `seq_put_decimal_ull(m, ' ', wchan)` — emitting the *absolute*
    address with no access check. Because kernel text is randomized by a single
    KASLR slide, one known sleeping address (e.g. a task parked in a well-known
    syscall wait) reveals `slide = leaked_addr - known_static_addr`. That single
    subtraction de-randomizes the entire kernel image, turning every later
    exploit-time symbol into a known address.

    There were two exposure vectors:

    - **`/proc/PID/stat`** (the numeric `wchan` field) printed the raw pointer.
    - **`/proc/PID/wchan`** fell back to printing the absolute address when symbol
      lookup failed (no `CONFIG_KALLSYMS`, or a lookup error), again with no check.

    The 2015 fix ("fs/proc, core/debug: Don't expose absolute kernel addresses via
    wchan") makes `/proc/PID/stat` always emit `0` for `wchan`, and makes
    `/proc/PID/wchan` return only the *symbolic* function name (or `0`), never a raw
    address. Modern `proc(5)` documents `wchan` as field 35, subject to a ptrace
    access-mode check; when denied or when the value would be a kernel pointer it
    reads as `0`. This is the same family of policy as
    [kptr-restrict-pk-pointer-leak-bypass](kptr-restrict-pk-pointer-leak-bypass.md):
    `%pK` / `kptr_restrict` zeroes pointers for unprivileged readers.

## Walkthrough

On a modern, patched kernel the leak is closed — `wchan` reads `0`:

```console
$ cat /proc/self/stat
1234 (cat) R 1100 1234 1100 ... 0 0 17 0 ...
                                ^ field 35 (wchan) = 0 on patched kernels
```

Extract field 35 specifically (note the `comm` field can contain spaces/parens, so
parse from the closing `)`):

```console
$ awk '{ s=$0; sub(/^[^)]*\) /,"",s); n=split(s,a," "); print a[33] }' /proc/self/stat
0
```

(`wchan` is field 35 overall; after stripping `pid (comm) `, it is the 33rd
remaining token.)

On an **old / unpatched** kernel (pre-4.x with the issue), the same read returned a
raw kernel pointer instead of `0`:

```console
# vulnerable kernel, illustrative output
$ cat /proc/$$/stat | awk '{...}'
18446744071579792256          # 0xffffffff8123b380 -> a kernel text address
```

Turning that into the KASLR slide once you know the unrandomized address of the
sleep site (from the matching `System.map` / vendor kernel):

```c
unsigned long leaked = read_wchan_field(getpid());   /* e.g. 0xffffffff8123b380 */
unsigned long known  = 0xffffffff8123b380UL;          /* same symbol, no KASLR  */
unsigned long slide  = leaked - known;                /* KASLR base offset      */
```

Chain the recovered slide into any technique that needs absolute kernel addresses,
e.g. [kernel-function-pointer-overwrite](kernel-function-pointer-overwrite.md) or
ROP. Compare with other text-leak oracles such as
[proc-kallsyms-symbol-address-leak](proc-kallsyms-symbol-address-leak.md).

??? example "Why symbolic wchan is safe but numeric was not"
    `procps` tools (`ps -o wchan`) only ever needed the *name* of the blocking
    function, which they read from `/proc/PID/wchan`. The numeric address in the
    `stat` field served no userland purpose, so zeroing it broke nothing while
    removing the leak.

## Detection

- Audit for ancient kernels: read field 35 of `/proc/self/stat`; a non-zero value
  on a KASLR kernel indicates the legacy behavior.
- Unprivileged processes that parse `/proc/*/stat` field 35 and immediately do
  pointer arithmetic are a reasonable hunt for KASLR-leak tooling.

## Mitigation

- Run a kernel with the 2015 fix (long since in all maintained trees): `wchan` in
  `/proc/PID/stat` is unconditionally `0`.
- Set `kernel.kptr_restrict=2` and `kernel.perf_event_paranoid` high to close
  sibling pointer-leak channels.
- Mount `hidepid=2` on `/proc` so processes cannot read others' `stat` files at all.

## References

- [LKML: "fs/proc, core/debug: Don't expose absolute kernel addresses via wchan"](https://lkml.iu.edu/hypermail/linux/kernel/1510.0/00192.html)
- [man7 proc_pid_stat(5) — wchan is field 35](https://man7.org/linux/man-pages/man5/proc_pid_stat.5.html)
- [Documentation for /proc/sys/kernel/ — kptr_restrict](https://docs.kernel.org/admin-guide/sysctl/kernel.html)
