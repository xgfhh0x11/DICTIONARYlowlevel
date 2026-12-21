# EntryBleed (CVE-2022-4543)
> Prefetch + iTLB timing leaks the Linux kernel KASLR base even under KPTI, because the syscall entry trampoline stays mapped in user page tables.

## Mechanism

!!! note "Bug class: KPTI leaves entry text TLB-visible to userspace"
    Kernel Page Table Isolation (KPTI, see ../sidechannel/kpti.md) was introduced
    to stop Meltdown-style reads of kernel memory by giving userspace a stripped
    page table that does **not** map the kernel. But the CPU must still have *some*
    kernel code mapped while running in user mode so the transition back into the
    kernel can occur. KPTI therefore keeps a small **entry trampoline**, including
    `entry_SYSCALL_64`, mapped in the user page table — and that mapping moves
    with the rest of the randomized kernel image.

    EntryBleed (William Liu, CVE-2022-4543) observes that this still-mapped entry
    text leaks the KASLR slide through a microarchitectural timing channel. The
    `prefetch` instruction does not fault and produces no architectural result,
    but it is **faster when the target virtual address is already present in the
    TLB** and slower when a page-table walk is required. Since user code can keep
    the entry page resident in the instruction TLB simply by making syscalls, an
    attacker can time `prefetch` against candidate kernel addresses and detect
    the one that hits — revealing where the kernel was loaded. The broken
    invariant is **address-layout secrecy**: KPTI hides kernel *data* from reads
    but does not hide the *location* of the entry text from a TLB-timing oracle.

## Walkthrough

High-level reproduction from the public Will's Root write-up and the HASP 2023
paper. No exploit code is reproduced.

??? example "Conceptual KASLR-base recovery"
    1. **Warm the iTLB.** Repeatedly issue any syscall so the page containing
       `entry_SYSCALL_64` is cached in the instruction TLB.
    2. **Sweep candidate bases.** The kernel text lives somewhere in a known
       randomized window (the `0xffffffff8...` region). For each candidate
       address at KASLR granularity:

        ```text
        for addr in kernel_text_candidates:
            t0 = rdtscp()
            prefetch(addr)          # no fault, no architectural effect
            t1 = rdtscp()
            record(addr, t1 - t0)
        ```

    3. **Pick the fast one.** The candidate that consistently prefetches fastest
       corresponds to the TLB-resident entry page; its offset reveals the KASLR
       slide. Averaging over ~tens-to-hundreds of iterations yields near-perfect
       accuracy in well under a second.
    4. **Use the slide.** The recovered base de-randomizes kernel symbols,
       turning otherwise hard-to-exploit kernel bugs into reliable ones. The
       technique also works to leak a KVM guest's kernel base.

!!! warning
    EntryBleed needs no special privilege or misconfiguration — any local
    unprivileged process on an affected Intel system can run it, which is why it
    is described as a *universal* KASLR bypass under KPTI.

## Detection

- **Prefetch + `rdtsc(p)` loops:** tight loops mixing `prefetch`/`prefetchnta`
  with `rdtscp` over the kernel-text address range are a strong behavioral
  signal; EDR/host monitoring can flag binaries exhibiting this pattern.
- **HPC anomalies:** bursty TLB activity and timing instrumentation from
  non-performance-tooling processes is unusual; performance-counter monitors can
  surface it.
- **Syscall flooding before a probe:** an abnormal burst of trivial syscalls used
  only to keep the entry page TLB-resident may precede the timing sweep.
- **Honeypot canaries:** monitoring for processes that appear to be brute-forcing
  the KASLR window via timing can catch exploit-staging.

## Mitigation

- **FGKASLR:** Function-Granular KASLR randomizes kernel function locations
  independently of the base, so leaking the entry trampoline no longer
  de-randomizes the rest of the kernel.
- **Decouple entry text from the base:** map the entry trampoline at an address
  that is not a fixed offset from the randomized kernel, removing the correlation
  the oracle relies on.
- **Reduce prefetch timing precision / restrict the channel:** mitigations that
  blunt `prefetch`-based TLB timing remove the oracle (the same class of defense
  used against ../sidechannel/prefetch-side-channel-attack.md and
  ../sidechannel/prefetch-side-channel-kaslr-break.md).
- **Stronger isolation:** flushing or partitioning user-visible TLB entries on
  kernel exit; keeping kernels patched (Red Hat and others track CVE-2022-4543).
- **Defense in depth:** because KASLR is only a probabilistic hardening layer,
  pair it with CFI, stack canaries, and bug-class elimination rather than relying
  on layout secrecy alone.

## References

- [Will's Root: EntryBleed — Breaking KASLR under KPTI with Prefetch (CVE-2022-4543)](https://www.willsroot.io/2022/12/entrybleed.html)
- [EntryBleed: A Universal KASLR Bypass against KPTI on Linux (HASP 2023, ACM DL)](https://dl.acm.org/doi/10.1145/3623652.3623669)
- [Red Hat Bugzilla: CVE-2022-4543 (EntryBleed)](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2022-4543)
