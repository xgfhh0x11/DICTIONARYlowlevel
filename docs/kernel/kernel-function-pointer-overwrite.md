# Kernel function pointer overwrite

> Corrupt a kernel object's callback/ops pointer (e.g. a `seq_operations` or `tty_operations` entry) so that the next syscall that dispatches through it jumps to an attacker-chosen address — turning a write primitive into RIP control.

## Mechanism

The Linux kernel is built around indirect dispatch: file operations, sequence iterators, TTY line disciplines, netlink handlers, and countless drivers all call through tables of function pointers. A `read()`, `ioctl()`, or `close()` on a file descriptor is dispatched as `obj->ops->handler(obj, ...)`. The kernel trusts that these pointers point at legitimate text. There is no per-call validation that the target lies in the kernel `.text` range.

!!! note
    If an attacker can write into one of these objects (via heap overflow, UAF reclaim, or out-of-bounds write) and overwrite a callback pointer, the *very next* dispatch through it transfers control to the chosen value. `struct seq_operations` is the textbook target: it is four function pointers (`start`, `stop`, `next`, `show`), it is allocated in **kmalloc-32** when a `single_open()`-backed file like `/proc/self/stat` is opened, and any of the four is reached by a userspace syscall — `read()` on the proc fd walks `start`→`show`→`next`→`stop`. Overwrite `start` (offset 0x0), call `read()`, and RIP is yours. `struct tty_operations` (reached via the `tty_struct->ops` pointer, populated when `/dev/ptmx` is opened) is the analogous "vtable" target reached via `ioctl()`/`write()` on the pty.

The invariant being violated: indirect-call targets in the kernel are *data*, not code, and live in writable slab memory next to attacker-reachable allocations. Control-flow integrity holds only as long as that data is not attacker-controlled. Defeat the integrity of the pointer and you defeat the integrity of the call.

## Walkthrough

This assumes you already have a write primitive over the object and a kernel-base leak (see [kernel-base-leak-via-ops-pointer.md](kernel-base-leak-via-ops-pointer.md)).

1. Allocate/reclaim the victim object. For `seq_operations`, open `/proc/self/stat`:

```c
int fd = open("/proc/self/stat", O_RDONLY);   // allocates struct seq_operations in kmalloc-32
```

2. Overwrite a callback. The layout reached first by `read()` is `start` at offset 0x0:

```c
struct seq_operations {       // offset
    void *(*start)(...);      // 0x00  <- overwrite this
    void  (*stop) (...);      // 0x08
    void *(*next) (...);      // 0x10
    int   (*show) (...);      // 0x18
};
```

Using your write primitive (e.g. a UAF-overlapped writable object), set `start` to the desired target. A common first stop is a stack-pivot gadget so you can pivot into a ROP chain, since at the call site RSP still points at the kernel stack:

```c
unsigned long target = kbase + STACK_PIVOT_GADGET;  // e.g. "mov rsp, rax ; ret" style pivot
write_qword(overlap, 0x00, target);                 // clobber seq_operations.start
```

3. Trigger the dispatch:

```c
char buf[16];
read(fd, buf, sizeof(buf));   // kernel calls seq_operations.start(...) -> attacker target
```

At this point RIP = `target`. For privilege escalation the classic continuation is a ROP chain calling `commit_creds(prepare_kernel_cred(0))` then returning to userspace via the KPTI trampoline (see [commit-creds.md](commit-creds.md)).

!!! warning
    `seq_operations.start` is called with controlled-ish argument registers but you do **not** get clean RIP→shellcode under SMEP/KPTI — you land in kernel context with kernel page tables, so a userspace target faults. Use a kernel-text gadget (stack pivot or `commit_creds` gadget chain), not a userland address. Also, after hijacking, the `read()` path will likely try to call `stop`/`show` too; if your chain returns normally the corrupted struct may be re-entered — escalate and exit (signal/`do_task_dead`) rather than returning cleanly.

## Detection

- KASAN/KFENCE flag the underlying overflow/UAF write that lands on the ops pointer.
- An indirect call whose target is outside the kernel `.text` range is exactly what `CONFIG_CFI_CLANG` (kCFI) is built to catch at the call site.

## Mitigation

- **kCFI / `CONFIG_CFI_CLANG`** enforces that indirect-call targets match the expected function-type signature; a stack-pivot gadget address fails the type check and traps. This is the single strongest mitigation against ops-pointer hijacks.
- **SMEP/SMAP + KPTI** prevent the cheap variant (pointing the callback straight at userspace shellcode), forcing the attacker into kernel-text ROP.
- Heap hardening (`RANDOM_KMALLOC_CACHES`, cache separation, freelist randomisation) raises the cost of reliably reclaiming the victim object; see [kmalloc-cache-feng-shui.md](kmalloc-cache-feng-shui.md).
- Removing the write primitive (the overflow/UAF) is the real fix.

## References

- [The seq_file Interface — Linux kernel documentation (struct seq_operations fields)](https://www.kernel.org/doc/html/v5.8/filesystems/seq_file.html)
- [kernel alchemy pt. 1: developing exploit primitives with CVE-2025-20741 (hyprblog) — corrupting seq_operations pointers for "instant RIP control"](https://blog.coffinsec.com/0day/2026/04/02/kernel-alchemy-pt1.html)
- [PAWNYABLE UAF Walkthrough (Holstein v3) — hijacking the tty_operations vtable via ioctl()](https://h0mbre.github.io/PAWNYABLE_UAF_Walkthrough/)
