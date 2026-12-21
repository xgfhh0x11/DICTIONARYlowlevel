# Kernel base leak via ops pointer

> Reclaim a freed slab chunk with an object full of kernel function pointers (e.g. `seq_operations`), read one of those pointers back, and subtract its compile-time offset to recover the KASLR base.

## Mechanism

KASLR randomises the kernel image load address by a single per-boot slide. Every function in the kernel text keeps its *relative* position; only the base moves. So if you ever learn the runtime address of **one** known symbol, the slide is `leaked_addr - known_offset`, and the entire text/data layout follows. The whole game is therefore to read back a single pointer that the attacker knows the symbolic identity of.

!!! note
    A small set of kernel objects are "all function pointers and nothing else", which makes them ideal leak donors. `struct seq_operations` is the canonical example: it holds `start`, `stop`, `next`, and `show` callbacks. When a file backed by `single_open()` (such as `/proc/self/stat`) is opened, the kernel allocates a `seq_operations` and populates it with pointers to the generic helpers `single_start`, `single_next`, `single_stop` plus the file's own `show`. `seq_operations` is 0x20 bytes, so it lands in **kmalloc-32** (or kmalloc-cg-32 on accounted paths). If an attacker holds a dangling/overlapping read primitive over a kmalloc-32 chunk and then opens `/proc/self/stat`, the freed chunk is reclaimed by a fresh `seq_operations`. Reading the chunk now yields four live kernel-text pointers. Any one of them defeats KASLR.

The invariant that makes this work: `single_next` (and friends) live at a *fixed* offset from `_text` for a given kernel build. The randomisation is a single additive slide applied to the whole image, so `kernel_base = leaked_single_next - offsetof_single_next_from_base`. No brute force, no probabilities — one read, one subtraction.

## Walkthrough

The pattern requires (a) a memory-disclosure or UAF read over a kmalloc-32 chunk and (b) the ability to make the kernel allocate a `seq_operations` into that chunk.

1. Free (or obtain a dangling pointer to) a kmalloc-32-sized object you can still read.
2. Spray `seq_operations` by opening many `/proc/self/stat` descriptors, so the freed chunk is reclaimed:

```c
// each open() of a single_open()-backed file allocates one struct seq_operations (kmalloc-32)
int fds[256];
for (int i = 0; i < 256; i++)
    fds[i] = open("/proc/self/stat", O_RDONLY);
```

3. Trigger your read primitive against the overlapped chunk. The reclaimed layout is, in order, the four `seq_operations` fields:

```c
struct seq_operations {
    void *(*start)(struct seq_file *m, loff_t *pos);  // single_start
    void  (*stop) (struct seq_file *m, void *v);      // single_stop
    void *(*next) (struct seq_file *m, void *v, loff_t *pos); // single_next
    int   (*show) (struct seq_file *m, void *v);      // the file's show handler
};
```

4. The leaked qword at offset 0x10 (the `next` field) is `single_next`. Recover the base:

```c
unsigned long leaked_next = read_qword(overlap, 0x10);   // = single_next runtime addr
unsigned long kbase = leaked_next - SINGLE_NEXT_OFFSET;  // offset from System.map / vmlinux
```

`SINGLE_NEXT_OFFSET` is `single_next - _text` read once from a matching `vmlinux`/`System.map`:

```text
$ grep -E " single_next$" System.map
ffffffff8131c0e0 t single_next        # subtract _text (ffffffff81000000) -> 0x31c0e0
```

So `kbase = leaked_next - 0x31c0e0` on that build. A sane sanity check is `kbase & 0xfff == 0` and `kbase` in the canonical kernel range.

!!! warning
    Pick the field whose target you actually have a symbol for. `start`/`stop`/`next` point at the generic `single_*` helpers (stable across files); `show` points at the *file-specific* handler (`proc_pid_stat`-related), which is fine too but you must use the matching offset. Mixing offsets gives a plausible-looking but wrong base. Also, on kernels with `CONFIG_MEMCG` accounting the `/proc/self/stat` allocation may come from **kmalloc-cg-32**, a separate cache — your freed chunk must live in the *same* cache (use a cg-accounted victim object or a cross-cache step).

## Detection

- Function-pointer values read out through user-facing read paths are the signature; KASAN catches the underlying UAF/OOB read that enables the disclosure.
- Anomalous bursts of `open("/proc/self/stat")` (hundreds of descriptors) are a cheap heuristic for the reclaim spray.

## Mitigation

- `kptr_restrict` and `dmesg_restrict` close *direct* pointer-printing paths but do nothing against a UAF-driven memory read like this — the pointer is exfiltrated as raw bytes, not via `%pK`.
- `CONFIG_RANDOM_KMALLOC_CACHES` and cache separation (`kmalloc-cg-*`) make it harder for the freed chunk and the `seq_operations` allocation to land in the same cache, blunting same-cache reclaim (see [kmalloc-cache-feng-shui.md](kmalloc-cache-feng-shui.md) and [cross-cache-attack.md](cross-cache-attack.md)).
- The real fix is removing the read primitive (the UAF/OOB) itself.

## References

- [The seq_file Interface — Linux kernel documentation (struct seq_operations fields)](https://www.kernel.org/doc/html/v5.8/filesystems/seq_file.html)
- [kernel alchemy pt. 1: developing exploit primitives with CVE-2025-20741 (hyprblog) — seq_operations is "nothing but function pointers"](https://blog.coffinsec.com/0day/2026/04/02/kernel-alchemy-pt1.html)
- [CVE-2026-23111: nftables UAF — reclaim freed kmalloc-cg-32 with seq_operations, leak base by subtracting known offset](https://thecybersecguru.com/news/cve-2026-23111-linux-kernel-nftables-privilege-escalation/)
