# seq_operations function-pointer overwrite / leak

> Spray the 32-byte `struct seq_operations` (allocated when opening files like `/proc/self/stat`) to leak a kernel `.text` pointer for KASLR, or overwrite its function pointers to hijack control flow on `read()`.

## Mechanism

`struct seq_operations` holds four function pointers (`start`, `stop`, `next`, `show`) that drive the kernel's seq_file interface. The whole struct is `0x20` bytes, so it is allocated from the **kmalloc-32** general cache. Opening a seq_file-backed procfs file such as `/proc/self/stat` allocates a fresh one — an unprivileged, repeatable allocation in kmalloc-32.

!!! note
    Two properties make it a prime exploit object. (1) **Leak:** its four pointers point into kernel `.text`; reading them through an out-of-bounds / UAF read yields a text address, and subtracting a fixed offset gives the kernel base — defeating KASLR. (2) **Hijack:** calling `read()` on the fd reaches `seq_read()`, which dereferences and *calls* `seq->op->start/show/...`; overwriting those pointers via a write primitive redirects RIP into an attacker-chosen gadget. With `CONFIG_SLAB_FREELIST_RANDOM` off, SLUB hands back freed kmalloc-32 chunks LIFO, making the reclaim of a just-freed victim chunk deterministic.

## Walkthrough

Spray seq_operations into freed kmalloc-32 slots, then leak and/or hijack:

```c
struct seq_operations {            // 0x20 bytes => kmalloc-32
    void *(*start)(struct seq_file *, loff_t *);
    void  (*stop) (struct seq_file *, void *);
    void *(*next) (struct seq_file *, void *, loff_t *);
    int   (*show) (struct seq_file *, void *);
};

int fds[256];
for (int i = 0; i < 256; i++)
    fds[i] = open("/proc/self/stat", O_RDONLY);   // each spreads one seq_operations
```

- **Leak path:** trigger the bug's OOB/UAF read over a sprayed chunk; the bytes are a `.text` pointer (e.g. `single_start`). `kbase = leaked - known_offset`.
- **Hijack path:** use the write primitive to overwrite `seq->op->start` (or `stop`) with a stack-pivot gadget, then `read(fds[i], buf, 1)` to enter `seq_read()` and fire the corrupted pointer → ROP.

Expected result: a leaked kernel-text address, or RIP control at the moment of `read()`.

## Mitigation

`CONFIG_SLAB_FREELIST_RANDOM` and `CONFIG_SLAB_FREELIST_HARDENED` reduce reclaim determinism; CFI (`CONFIG_CFI_CLANG` / FineIBT) blocks calling an arbitrary gadget through the overwritten pointer; `kptr_restrict` and removing infoleak primitives blunt the KASLR-leak half.

## References

- [Easy Kernel Challenge Writeup — seq_operations (Zayy)](https://medium.com/@zayy4699/easy-kernel-challenge-writeup-1c261934204e)
- [CVE-2022-0185 — seq_operations KASLR leak (Will's Root)](https://www.willsroot.io/2022/01/cve-2022-0185.html)
