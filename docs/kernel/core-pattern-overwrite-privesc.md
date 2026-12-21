# core_pattern overwrite privesc

> Overwrite the kernel's core-dump handler string with `|/path` so any process crash runs an attacker program as root.

## Mechanism

`/proc/sys/kernel/core_pattern` (backed by the in-kernel global `core_pattern[]`) controls how core dumps are handled. Per the kernel admin docs, if the first character of the pattern is `|`, the kernel treats the rest as a command to run: `do_coredump()` sets `ispipe`, parses the pattern with `format_corename()`/`argv_split()`, and launches the named program via `call_usermodehelper()` with the core dump piped to its stdin.

!!! note
    That helper runs in the kernel's root usermodehelper context. So overwriting `core_pattern` to `|/path/to/script` and then crashing **any** process executes the script as root. This is the same usermodehelper sink as `modprobe_path`, but the trigger is "any segfault" rather than "execute a bad-magic file" — convenient in sandboxes that allow crashing a process but block executing new files. Piping core dumps also bypasses the `RLIMIT_CORE` size limit, so the helper fires even when `ulimit -c 0`.

## Walkthrough

To demonstrate the sink with root setup:

```sh
echo '|/tmp/evil.sh' > /proc/sys/kernel/core_pattern
```

From a kernel R/W or ROP chain, overwrite the global directly. Example chain fragment writing the literal `"|/evil"`:

```c
payload[i++] = pop_rax_ret;
payload[i++] = 0x6c6976652f7c;          // "|/evil" little-endian
payload[i++] = pop_rsi_pop1_ret;
payload[i++] = core_pattern + kernel_base_offset;   // dest address
// ... store rax at [rsi]
```

Trigger by crashing a process you control:

```c
*(volatile char *)0 = 0;   // or raise(SIGSEGV);
```

Expected console output: `Segmentation fault (core dumped)`, and the kernel runs `/evil` as root with the core stream on stdin.

!!! warning
    `core_pattern` is **not** namespaced — containers share the host's value. Historically this has enabled container-escape variants where a process inside a container triggers a crash that runs a host-root helper.

## Detection

Monitor writes to `/proc/sys/kernel/core_pattern` (e.g. Aqua Tracee's "Core Pattern Modification" signature). A pipe-prefixed value pointing at a non-standard path is a strong indicator.

## Mitigation

Set an absolute, non-pipe path such as `/var/crash/%e-%p.core`. As with `modprobe_path`, `CONFIG_STATIC_USERMODEHELPER` routes all helpers through one fixed binary.

## References

- [Linux Kernel PWN | 01 From Zero to One (Fernweh)](https://blog.wohin.me/posts/linux-kernel-pwn-01/)
- [Documentation for /proc/sys/kernel/ (kernel.org)](https://docs.kernel.org/admin-guide/sysctl/kernel.html)
