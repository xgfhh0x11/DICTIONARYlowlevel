# Stack Pivot into physmap/direct-map

> Spray a controlled payload into userspace so it appears in the kernel's direct map (physmap), then pivot the kernel stack pointer onto that kernel-resident alias — defeating SMEP/SMAP (ret2dir).

## Mechanism

!!! note
    The Linux kernel keeps a **linear ("direct") mapping of all physical RAM** at a
    fixed kernel-virtual base, the *physmap*. On x86-64 the runtime base is the symbol
    `page_offset_base` (compile-time constant `__PAGE_OFFSET`, `0xffff888000000000` on
    modern kernels; `0xffff880000000000` on pre-4.20 kernels). With 4-level (48-bit)
    paging the region spans `ffff888000000000`–`ffffc87fffffffff` (64 TB); with 5-level
    (57-bit) paging it spans 32 PB.

    The key invariant: **every physical frame handed to userspace is simultaneously
    mapped into the kernel through the physmap.** A user page therefore has a kernel
    *synonym* — a direct-map virtual address that aliases the same physical bytes.

    This breaks the assumption behind ret2usr defenses. SMEP/SMAP (and ARM PXN/PAN,
    PaX KERNEXEC/UDEREF) stop the kernel from executing or reading *user* pages. But a
    payload referenced through its physmap synonym is a **kernel** address — the CPU
    sees a kernel page, so SMEP/SMAP do not fire. *ret2dir* ("Rethinking Kernel
    Isolation," Kemerlis, Polychronakis, Keromytis, USENIX Security 2014) names this
    technique: rather than `ret2usr`-ing into a user page, the exploit directs control
    or a stack pivot into the kernel-resident synonym of attacker-controlled data.

    A **stack pivot** completes the attack. After hijacking control flow, a gadget that
    loads RSP from a controlled register — `xchg rsp, rXX ; ret`, `mov rsp, ...`, or
    `leave ; ret` — relocates the kernel stack onto a fake stack / ROP chain that the
    attacker placed at a predictable physmap address by spraying. Because the chain
    lives in the direct map, no user-page access occurs during the ROP execution.

    The synonym of a user address is computable from its physical frame number:

    ```
    PFN(uaddr) = pagemap[(uaddr/4096) * 8][0:54]
    SYN(uaddr) = page_offset_base + 4096 * (PFN(uaddr) - PFN_MIN)
    ```

    On KASLR kernels (`CONFIG_RANDOMIZE_MEMORY` / `CONFIG_RANDOMIZE_BASE`) the
    physmap base is randomized at boot, so an info leak of `page_offset_base` is
    required before pivoting.

## Walkthrough

Step 1 — **physmap spray**: blanket physical RAM with copies of the payload by
allocating many anonymous pages and writing the ROP chain into each:

```c
void *physmap_spray[16 * 1024];                 /* ~64 MB of copies */
for (int i = 0; i < 16 * 1024; i++) {
    void *mp = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(mp, payload, 0x500);                  /* fake stack / ROP chain */
    physmap_spray[i] = mp;
}
```

Step 2 — **derive a direct-map target**. Historically `/proc/<pid>/pagemap` gave the
PFN directly (apply `SYN()` above). With the spray covering a large region you can
instead aim for a page-aligned physmap address that lands inside it:

```c
/* guess a synonym address within the sprayed region */
unsigned long physmap_ptr = (g_buf & ~0xfffUL) + 16 * 1024 * 1024;
/* e.g. 0xffff888001a39000 — not perfectly stable run-to-run, hence the wide spray */
```

Step 3 — **pivot**. Overwrite the saved kernel RIP (e.g. via a corrupted function
pointer or overflowed kernel object) with a pivot gadget so RSP lands on the chain:

```
0xffffffff8107b6b8 : xchg eax, esp ; ret   ; note: 32-bit xchg zeroes top 32 bits of RSP
```

The Lexfo CVE-2017-11176 writeup exploits exactly that aliasing quirk: because
`xchg eax, esp` zeroes the upper 32 bits, it sets `ULAND_WQ_ADDR = FAKE_STACK_ADDR
+ 0x100000000` so the truncated RSP still points at the controlled stack. After the
pivot, the ROP chain in the physmap executes in kernel context.

Expected result: control transfers to the sprayed ROP chain at a kernel-space
(direct-map) address, with SMEP/SMAP never triggering because no user page is
touched. Modern caveat: `/proc/<pid>/pagemap` is no longer world-readable, removing
the easy PFN→synonym leak, so spraying-and-guessing (or a separate physmap-address
leak) is required.

## Detection

- A kernel oops where RSP suddenly points into the direct-map range
  (`0xffff8880…`+) after an indirect call/return is a hallmark of a physmap pivot.
- Large bursts of anonymous `mmap` allocations immediately before a crash suggest a
  physmap spray.

## Mitigation

- **XPFO (eXclusive Page Frame Ownership)** — the ret2dir paper's targeted defense
  (Haefliger, Stecklina, Aziz, Andersen). Pages destined for userspace are unmapped
  from physmap on allocation and remapped (and zeroed) on reclaim, so the synonym
  faults. See [exclusive-page-frame-ownership](exclusive-page-frame-ownership.md).
  Naive stale-TLB flushing made it very expensive (`make -j` system time up to
  26.37× on 96 cores); lazy per-CPU deferred + batched flushes brought worst-case
  overhead to ~1.27–1.28×. XPFO is x86-64 / 4K-page only and not merged mainline.
- **SMAP/SMEP** ([smap-bypass-via-kernel-resident-payload](smap-bypass-via-kernel-resident-payload.md))
  block ret2usr but **not** ret2dir on their own — the payload is a kernel page.
- **KASLR of the physmap base** (`CONFIG_RANDOMIZE_MEMORY`) raises the bar by forcing
  a `page_offset_base` leak, but does not by itself prevent the pivot. See
  [kernel-address-space-layout-randomization](kernel-address-space-layout-randomization.md).

## References

- [Exclusive page-frame ownership (LWN.net)](https://lwn.net/Articles/700647/)
- [Add support for eXclusive Page Frame Ownership (XPFO) (LWN.net)](https://lwn.net/Articles/699116/)
- [XPFO v6 — lazy TLB flush performance (LWN.net)](https://lwn.net/Articles/784839/)
- [x86-64 memory map (Documentation/x86/x86_64/mm.txt, kernel.org)](https://www.kernel.org/doc/Documentation/x86/x86_64/mm.txt)
- [Kernel Exploitation Techniques: Turning The (Page) Tables (sam4k)](https://sam4k.com/page-table-kernel-exploitation/)
- [Linux Kernel PWN | 05 ret2dir (Fernweh)](https://blog.wohin.me/posts/linux-kernel-pwn-05/)
- [CVE-2017-11176: A step-by-step Linux Kernel exploitation, part 4/4 (Lexfo)](https://blog.lexfo.fr/cve-2017-11176-linux-kernel-exploitation-part4.html)
