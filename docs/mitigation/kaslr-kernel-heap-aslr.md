# KASLR / Kernel Heap ASLR

> Randomizing the kernel image base (the "kernel slide") and kernel heap layout so that an attacker cannot predict the absolute addresses needed to redirect kernel control flow or corrupt kernel data.

## Mechanism

!!! note "Security invariant"
    KASLR enforces that **absolute kernel virtual addresses are not knowable a
    priori**. At boot the kernel chooses a random slide that shifts the entire
    kernel image (and, with kernel-heap ASLR, the base/layout of kernel allocators)
    by an unpredictable amount. An exploit that needs to point an indirect call,
    return address, or corrupted pointer at a specific kernel function or object can
    no longer hardcode the target. This raises the bar by forcing the attacker to
    first obtain an **information leak** (or a side-channel oracle) that reveals one
    kernel address, from which the slide — and thus everything else — can be
    derived.

KASLR is probabilistic defense-in-depth: its strength is the *entropy* of the
slide and the *difficulty* of leaking an address. It does not by itself prevent
memory corruption; it denies the attacker the address knowledge needed to weaponize
it reliably.

## Walkthrough

Conceptually, across XNU/iOS, Linux, and Windows:

1. **Slide selection at boot.** The loader/early kernel draws a random value and
   relocates the kernel image base by that slide. On iOS the kernel slide is a
   well-documented concept; on Linux the equivalent randomizes the physical/virtual
   base of the decompressed kernel; Windows randomizes the kernel and driver load
   addresses.
2. **Heap/allocator randomization.** Kernel allocators add randomization to where
   zones/slabs are placed and, in hardened allocators, to freelist order
   (see `slab-freelist-randomization.md`), so heap object addresses are not
   predictable either.
3. **Entropy budget.** The number of random bits in the slide bounds brute-force
   resistance; too few bits invite guessing or spraying to reduce entropy.

??? example "Publicly documented bypass classes"
    KASLR is routinely defeated, not by breaking the randomness, but by *leaking*
    it:

    - **Pointer/info leaks.** A single leaked kernel pointer reveals the slide; this
      is the dominant technique (see `info-leak-pointer-leak-aslr-bypass.md`).
    - **Timing / micro-architectural oracles.** The *prefetch* side channel and the
      *double page fault* / TLB-timing attacks distinguish mapped vs. unmapped
      kernel pages; **DrK** uses Intel TSX abort timing to recover kernel layout;
      BTB collisions ("jump over ASLR") leak code addresses.
    - **Brute force on low entropy.** Where the slide has few bits, repeated
      guessing or heap/stack spraying (see `aslr-brute-force.md`) can succeed.

    These are why KASLR is paired with KPTI, kptr_restrict, and stronger
    primitives rather than relied on alone.

## Detection

- **Linux:** `cat /proc/cmdline` for `nokaslr`; `/sys` and boot logs indicate KASLR
  state; `kptr_restrict` and `dmesg_restrict` reduce the leak surface.
- **Windows:** kernel/driver base addresses differ across reboots when KASLR is
  active; VBS/HVCI strengthen the surrounding posture.
- **iOS/XNU:** the kernel slide differs per boot; research tooling reads it via
  privileged interfaces on development devices only.
- **Anomalies:** repeated, rapid kernel-address probing, page-fault timing loops,
  or TSX-abort timing loops are signals of an active KASLR-derandomization attempt.

## Mitigation

- Maximize slide entropy and enable kernel-heap randomization; do not disable
  KASLR for convenience.
- Suppress address leaks: restrict `kallsyms`/`kptr_restrict`, sanitize kernel
  pointers in logs and to userspace, and apply pointer hashing.
- Pair KASLR with **KPTI/KVA shadow** (to blunt Meltdown-class leaks),
  control-flow integrity (`kernel-control-flow-guard.md`,
  `kernel-control-flow-integrity.md`), and hardened allocators
  (`slab-freelist-randomization.md`, `kalloc-type.md`).
- Apply micro-architectural mitigations that close timing oracles (prefetch, TSX,
  TLB) where feasible.

## References

- [Prefetch Side-Channel Attacks: Bypassing SMAP and Kernel ASLR (Gruss et al.)](https://gruss.cc/files/prefetch.pdf)
- [Breaking Kernel Address Space Layout Randomization with Intel TSX (DrK)](https://taesoo.kim/pubs/2016/jang:drk-ccs.pdf)
- [ASLR & the iOS Kernel — How virtual address spaces are randomised (Billy Ellis)](https://bellis1000.medium.com/aslr-the-ios-kernel-how-virtual-address-spaces-are-randomised-d76d14dc7ebb)
- [Exploiting a Linux Kernel Infoleak to bypass Linux kASLR](https://marcograss.github.io/security/linux/2016/01/24/exploiting-infoleak-linux-kaslr-bypass.html)
