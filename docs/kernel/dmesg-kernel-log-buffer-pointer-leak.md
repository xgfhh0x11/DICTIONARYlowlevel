# dmesg / kernel log buffer pointer leak

> Read raw kernel addresses out of the printk ring buffer — oops/WARN/BUG register dumps print true (unhashed) kernel pointers, defeating KASLR.

## Mechanism

!!! note
    The kernel keeps all log messages in a circular **printk ring buffer**, exposed to
    userspace through `dmesg(8)`, `/dev/kmsg`, the syslog-daemon files
    (`/var/log/syslog`, `/var/log/kern.log`), and the `syslog(2)`/`klogctl` syscall — all
    reading the same buffer. When the kernel hits a fault, `WARN()`, `BUG()`, or an oops,
    it dumps **register state, a call trace, and the faulting instruction pointer (RIP)**.
    Since Linux 4.15 the plain `%p` specifier is *hashed*, but oops register dumps and the
    `RIP:` line are emitted as **raw hex register values, not through `%p`**, so they
    bypass hashing and reveal real kernel virtual addresses. From a leaked `.text` address
    minus a known symbol offset, the attacker computes the KASLR slide.

`syslog(2)` actions: `SYSLOG_ACTION_READ_ALL` = 3 (read all remaining), `READ_CLEAR` = 4,
`SIZE_BUFFER` = 10. Per the man page, *all commands except 3 and 10 require privilege*, and
since 2.6.37 even 3/10 are allowed to unprivileged processes only when
`kernel.dmesg_restrict` is 0. The capability is `CAP_SYSLOG`.

## Walkthrough

```sh
dmesg                 # syslog(2) / /dev/kmsg; respects dmesg_restrict
cat /dev/kmsg         # raw ring-buffer device
cat /var/log/syslog   # persisted copy from the syslog daemon
dmesg | grep -E 'RIP:|ffffffff[0-9a-f]{8}'   # pull kernel addresses
```

Via the syscall directly (`SYSLOG_ACTION_READ_ALL`):

```c
#include <sys/klog.h>
char buf[1<<16];
/* int klogctl(int type, char *bufp, int len); */
int n = klogctl(3 /* SYSLOG_ACTION_READ_ALL */, buf, sizeof(buf));
```

A real WARN trace from the kernel bug-hunting docs shows the symbol+offset and instruction
pointer that leak addresses:

```
WARNING: CPU: 1 PID: 28102 at kernel/module.c:1108 module_put+0x57/0x70
...
[<c109e8a7>] ? module_put+0x57/0x70
```

```
BUG: unable to handle kernel NULL pointer dereference at   (null)
IP: [<c06969d4>] iret_exc+0x7d0/0xa59
```

On x86_64 the modern form is `RIP: 0010:<symbol>+offset/len` with full `ffffffff........`
addresses, and the register dump (RSP/RAX/.../R15) carries raw stack/heap/text pointers.

!!! warning
    Some drivers leak addresses even without an oops. **CVE-2018-7273** had the floppy
    driver's `show_floppy` in `drivers/block/floppy.c` print addresses of kernel functions
    and globals straight into dmesg, readable by any user to defeat KASLR. (The exact printk
    format string was not recoverable from the advisory.)

## Detection

Oops/WARN spikes in the log, repeated `syslog(2)` `READ_ALL`/`READ_CLEAR` calls, or a
process triggering controlled faults to harvest a survivable leak are observable signals.

## Mitigation

- `sysctl -w kernel.dmesg_restrict=1` (`CONFIG_SECURITY_DMESG_RESTRICT`) — requires `CAP_SYSLOG` to read the buffer.
- `kptr_restrict=2` — zeroes `%pK` pointers regardless of privilege.
- `panic_on_oops=1` — denies a repeatable, survivable oops-leak primitive.

## References

- [Documentation for /proc/sys/kernel/ (sysctl/kernel.rst)](https://www.kernel.org/doc/Documentation/admin-guide/sysctl/kernel.rst)
- [syslog(2) man page](https://man7.org/linux/man-pages/man2/syslog.2.html)
- [Bug hunting — The Linux Kernel documentation](https://www.kernel.org/doc/html/v5.0/admin-guide/bug-hunting.html)
- [CVE-2018-7273 (floppy show_floppy KASLR leak)](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2018-7273)
