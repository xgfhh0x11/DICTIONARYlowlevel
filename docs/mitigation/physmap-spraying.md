# physmap Spraying

> Fill the attacking process's address space with many copies of a payload so the kernel's 1:1 direct map (physmap) is guaranteed to hold that payload at *some* guessable kernel-virtual address — the address-aliasing primitive behind ret2dir, which sidesteps SMEP/SMAP/KERNEXEC.

## Mechanism

!!! note "Why it works"
    For performance the Linux kernel keeps **physmap** (the *direct map*): a
    large, contiguous kernel-virtual region that maps part or all of physical RAM
    **1:1**. On x86-64 it covers up to 64 TB starting at `0xffff888000000000`,
    mapping page frames from frame zero upward. Consequently every page of
    physical memory has (at least) two virtual aliases — the userland mapping the
    owning process sees, and the kernel-resident physmap **synonym**. This
    *address aliasing* is the whole trick: data a user process writes to its own
    page is simultaneously readable/executable through a **kernel** address.

    If the attacker can leak the page frame number (PFN) of a user page — e.g.
    via `/proc/self/pagemap` — the synonym is computed directly:

    ```
    PFN(uaddr) = pagemap[uaddr] & 0x7fffffffffffff      # bits [0:54]
    SYN(uaddr) = PHYS_OFFSET + PAGE_SIZE * (PFN - PFN_MIN)
    ```

    When PFN leaking is unavailable, **spraying** turns probability into
    reliability: the attacker picks an arbitrary, fixed physmap address in
    advance and then fills its own address space with so many copies of the
    payload that the page frame backing that chosen kernel address is
    overwhelmingly likely to be one of the payload pages. The invariant exploited
    is simply that physmap covers *all* RAM, so flooding RAM with payload
    guarantees the target physmap slot holds payload.

## Walkthrough

This is a technique-building block for [ret2dir](../kernel/ret2dir.md): it
produces a *kernel-resident copy* of a user-controlled payload at a
predictable address. Steps below are the spraying half only.

**1. Build the payload page.** A page-sized buffer containing the fake object,
ROP chain, or shellcode that the kernel control-flow hijack will later jump to
or dereference.

**2. Spray it across the address space.** Repeatedly `mmap` anonymous pages and
copy the payload into each, so a large fraction of physical RAM becomes payload:

```c
#define SPRAY_PAGES (16 * 1024)
void *physmap_spray[SPRAY_PAGES];

for (int i = 0; i < SPRAY_PAGES; i++) {
    void *mp = mmap(NULL, 4096,
                    PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    memcpy(mp, payload, 0x500);   /* copy of the payload */
    physmap_spray[i] = mp;
}
```

Touching each page (the `memcpy`) forces the buddy allocator to actually hand
out page frames, materializing the payload throughout physical memory and thus
throughout physmap.

**3. Aim at a fixed physmap address.** Rather than discover where the spray
landed, the attacker hard-codes a chosen physmap address (a value within the
direct-map range that is very likely backed by RAM) and uses it as the kernel
control-flow target:

```c
/* attacker-chosen direct-map address expected to hold a payload copy */
unsigned long target = 0xffff888000000000UL + CHOSEN_OFFSET;
```

After spraying, that address aliases one of the payload pages with high
probability, so the kernel sees attacker bytes at a stable kernel-virtual
address.

!!! warning "Spraying is statistical"
    Spraying trades a precise PFN leak for a probability. Reliability depends on
    how much RAM the attacker can fill versus total RAM and other tenants'
    allocations; pinning the chosen page (avoiding swap/reclaim) and retrying
    raise success. With a real PFN leak via pagemap the guess becomes exact.

## Detection

The behavior is conspicuous: a process `mmap`-ing thousands of anonymous pages
and immediately writing identical payload bytes into all of them is a strong
heap/page-spray signal. Restricting `/proc/<pid>/pagemap` PFN bits to
unprivileged users removes the precise-aliasing oracle, forcing the noisier
spraying path. See
[proc-pid-pagemap-physical-address-leak](../kernel/proc-pid-pagemap-physical-address-leak.md).

## Mitigation

The structural fix is to break the alias itself.
[Exclusive Page Frame Ownership (XPFO)](exclusive-page-frame-ownership.md) —
proposed alongside ret2dir — unmaps a page frame from physmap while it is owned
by userspace and only restores the kernel alias when the frame returns to the
kernel, so the payload simply has no kernel-virtual synonym to target. Because
the payload lives in *kernel* memory, data-access and execution defenses keyed
on the user/kernel boundary —
[SMEP](supervisor-mode-execution-prevention.md),
[SMAP](supervisor-mode-access-prevention.md),
[PaX KERNEXEC/UDEREF](pax-uderef.md) — do **not** stop physmap spraying; the CPU
sees a legitimate kernel address.

## References

- Kemerlis, Polychronakis, Keromytis. *ret2dir: Rethinking Kernel Isolation (USENIX Security 2014).* —
  <https://www.usenix.org/system/files/conference/usenixsecurity14/sec14-paper-kemerlis.pdf>
- Kemerlis. *ret2dir: Deconstructing Kernel Isolation (Black Hat EU 2014).* —
  <https://www.blackhat.com/docs/eu-14/materials/eu-14-Kemerlis-Ret2dir-Deconstructing-Kernel-Isolation-wp.pdf>
- Fernweh. *Linux Kernel PWN | 05 ret2dir (physmap spraying walkthrough).* —
  <https://blog.wohin.me/posts/linux-kernel-pwn-05/>
