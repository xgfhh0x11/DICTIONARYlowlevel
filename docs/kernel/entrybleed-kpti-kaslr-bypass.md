# EntryBleed KPTI KASLR bypass (CVE-2022-4543)

> KPTI must keep the syscall/interrupt entry text mapped in the user page table; a prefetch timing side-channel locates that KASLR-randomized entry mapping, leaking the kernel base even under KPTI.

## Mechanism

!!! note
    KPTI (Kernel Page Table Isolation), the Meltdown mitigation, unmaps kernel pages from
    the user page table — but it **cannot** unmap the syscall/interrupt entry text, because
    the CPU must execute that code to switch CR3 from the user to the kernel page table. So
    `entry_SYSCALL_64` stays mapped at its KASLR-rebased address in the user page table, and
    its page-table entry has the global bit set so the TLB entry survives CR3 writes.

    A `prefetch` instruction leaks whether a virtual address is translatable via timing: a
    prefetch to an address already in the TLB completes fast; one to an unmapped address is
    slower (it triggers/abandons a page walk) — the Gruss et al. "Prefetch Side-Channel
    Attacks" primitive. Priming the iTLB with a syscall, then prefetch-probing candidate
    kernel addresses, reveals which one is the live entry mapping. Kernel base =
    `leaked_address - entry_SYSCALL_64_offset`. Red Hat: "any local attacker to easily,
    quickly, and reliably leak KASLR base via prefetch side-channels based on TLB timing for
    Intel systems."

## Walkthrough

The probe times a `prefetch` with serialized RDTSC and picks the minimum-latency address:

```
mfence; rdtscp            ; time A
lfence
prefetchnta [addr]
prefetcht2  [addr]
lfence
rdtscp                    ; time B
mfence
delta = B - A             ; small delta => TLB hit => mapped entry
```

Scan structure (from the willsroot.io writeup):

- Search window `0xffffffff80000000` .. `0xffffffffc0000000`, stepping `0x100000`.
- ~5 warmup iterations then 100+ measured per candidate; accumulate per-address timing.
- The address with the **minimum average latency** is the entry mapping; subtract the
  per-kernel `entry_SYSCALL_64` offset to get the kernel base.

!!! warning
    The x86-64 kernel image is mapped on a 2 MB boundary (`0x200000`, ~9 bits of text
    entropy), so only ~512 aligned slots need testing. The `entry_SYSCALL_64` offset is
    kernel-version-dependent (an example `0x400000` was reported but must be derived per
    target — do not hardcode it). Works on Intel and inside KVM `-cpu host`; de-randomizes in
    under a second. CVE-2022-4543, CVSS 5.5.

## Detection

High-frequency `prefetch`+`rdtscp` loops over kernel-range addresses are an unusual,
detectable pattern, but the technique uses only unprivileged instructions and leaves no
kernel-side trace.

## Mitigation

No simple flush fixes it. The writeup suggests randomizing the user-mapped entry/exit
handlers' virtual address independently of the kernel base, or placing them at a fixed
address unrelated to KASLR. Restricting high-resolution timers raises the bar but does not
close the channel.

## References

- [EntryBleed: Breaking KASLR under KPTI with Prefetch (willsroot.io)](https://www.willsroot.io/2022/12/entrybleed.html)
- [Red Hat Bugzilla - CVE-2022-4543](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2022-4543)
- [EntryBleed: A Universal KASLR Bypass against KPTI on Linux (HASP 2023)](https://dl.acm.org/doi/10.1145/3623652.3623669)
