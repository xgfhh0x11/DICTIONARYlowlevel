# House of Rust

> A leakless, full-PIE technique against glibc 2.32 Safe-Linking: chain tcache-stashing-unlink attacks and largebin attacks to overlap `tcache_perthread_struct`, FSOP-leak libc via `_IO_2_1_stdout_`, then drop a shell.

## Mechanism

!!! note "Invariant abused"
    Safe-Linking (glibc 2.32+) mangles every singly-linked free-list `fd` with `PROTECT_PTR(pos, ptr) = (pos >> 12) ^ ptr`, so corrupting a tcache/fastbin `fd` blindly is impossible without a heap leak. **But the tcache-stashing path does not go through a mangled `fd`.** When a smallbin is emptied during `_int_malloc`, leftover smallbin chunks are *stashed* into the matching tcache by writing `tcache_entry` pointers — and the stashing-unlink path follows the smallbin's doubly-linked `bk`/`fd` (which are **not** Safe-Linking-mangled) and writes the `tcache_perthread_struct` base (the `tcache_key`) into a freed chunk. By corrupting a smallbin chunk's `bk` low byte to point inside `tcache_perthread_struct`, a stash links the per-thread struct itself into a tcachebin, giving an allocation that overlaps tcache metadata — with no heap leak and no need to forge a mangled pointer. Largebin attacks (which also use unmangled `bk_nextsize`) are used to repair the half-broken pointers the stash leaves behind.

Targets **glibc 2.32** (Safe-Linking) on full-PIE binaries with **no leaks**; the core trick survived into later versions. Published by **c4ebt (2021)**.

## Walkthrough

Prerequisite: a **UAF** (write-after-free on freed chunks) where allocation pointers are not nulled, on a target whose stdout is not line/fully buffered (needed for the FSOP leak). Five stages:

1. **Heap feng shui.** Pre-allocate ~65 chunks (up to `0x1b00`) so later steps don't trigger unexpected servicing, and position the write-after-free chunks used downstream.

2. **Tcache-stashing-unlink+ (TSU+) + largebin attack.** With a `0x90` bin: free 7 chunks to tcache and 7 to the unsorted bin (sorting into the `0x90` smallbin). WAF-corrupt a victim's size, then corrupt its smallbin `bk` low byte to `0x80` so it points at `&tcache_head - 0x18` inside `tcache_perthread_struct`. A **largebin attack** fixes the broken `fd` (writes the second large chunk's address into the victim's `fd`). Triggering the stash links the per-thread struct into the `0x90` tcache — the next `0x90` allocation is served from inside `tcache_perthread_struct`.

3. **Tcache-stashing-unlink (TSU) + largebin attack.** Repeat with a `0xa0` bin and a *different* largebin. TSU (not TSU+) needs no writable target+0x18. This writes a **libc address** into `tcache_perthread_struct` near the Stage-2 overlap.

4. **stdout FSOP leak.** Edit the chunk overlapping `tcache_perthread_struct`; tamper the **2 low bytes** of the Stage-3 libc value to point at `_IO_2_1_stdout_` (brute-force **4 bits**, 1/16). Allocate to overlap stdout, then craft the file struct:

   ```c
   stdout->_flags      = 0xfbad1800;
   stdout->_IO_read_ptr = stdout->_IO_read_end = stdout->_IO_read_base = 0;
   /* null the LSB of _IO_write_base so it under-points -> leaks libc/heap */
   ```
   The next buffered write flushes attacker-chosen bytes, leaking libc.

5. **Shell.** With libc known, point a tcache head at `&__free_hook`, allocate it, write `__free_hook = system`, then `free()` a chunk containing `"/bin/sh\x00"` → `system("/bin/sh")`.

!!! warning "Footgun: pointer repair is mandatory"
    Both stash attacks leave the smallbin/largebin lists in a half-corrupted state. If the paired **largebin attack** does not repair the victim's `fd` before the stash runs, `_int_malloc` dereferences a bad pointer and crashes. The largebin attack and the stash are a matched pair, not independent steps.

??? example "Why target stashing instead of the `fd`"
    A direct tcache `fd` overwrite under Safe-Linking requires knowing `pos >> 12` (the chunk's own heap page), i.e. a heap leak. The stash path writes pointers derived from the **doubly-linked** smallbin/largebin metadata, which is never XOR-mangled — so a single low-byte `bk` overwrite is enough, and the whole exploit needs only a 4-bit guess rather than a leak.

## Detection

- A smallbin `bk` or largebin `bk_nextsize` pointing into `tcache_perthread_struct` is anomalous.
- `_IO_2_1_stdout_._flags == 0xfbad1800` with zeroed read pointers is the canonical stdout-FSOP signature.

## Mitigation

- glibc 2.32+ Safe-Linking is the protection this technique specifically routes around; later glibc adds alignment checks (`PROTECT_PTR` + `aligned`) and tighter tcache-stashing-count checks.
- glibc 2.34 removed `__free_hook`, so Stage 5 must instead pivot to FSOP/`_IO_*` or exit-handler targets.
- Newer `_IO_2_1_stdout_` vtable/`_codecvt` checks complicate the FSOP leak step.

## References

- [The House of Rust — c4ebt (writeup)](https://c4ebt.github.io/2021/01/22/House-of-Rust.html)
- [House-of-Rust — c4ebt (PoC repository)](https://github.com/c4ebt/House-of-Rust)
- [Overview of GLIBC heap exploitation techniques — 0x434b.dev](https://0x434b.dev/overview-of-glibc-heap-exploitation-techniques/)
