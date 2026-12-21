# Meltdown kernel memory read (Variant 3)

> Meltdown / Rogue Data Cache Load (RDCL), CVE-2017-5754: transiently read arbitrary kernel (and physical) memory from an unprivileged user process by racing the out-of-order pipeline against the supervisor-bit permission check.

## Mechanism

!!! note "Why it works"
    Operating systems map the kernel into every process's address space and rely
    on a **supervisor bit** in the page-table entry to forbid user access. The
    permission check is enforced *architecturally* — a user load of a kernel
    address ultimately raises a page fault and the result is discarded.

    The invariant Meltdown exploits is that **out-of-order execution runs ahead
    of the fault**. On affected Intel cores, a faulting load still places the
    forbidden byte into a temporary register, and *dependent* transient
    instructions execute on that value *before the exception is raised and the
    transient results are squashed*. As the paper puts it: vulnerable CPUs allow
    *"an unprivileged process to load data from a privileged (kernel or physical)
    address into a temporary CPU register"* and even *"perform further
    computations based on this register value, e.g., access to an array based on
    the register value."*

    Architecturally nothing leaks — the fault discards the register state. But
    the transient array access changes **cache state**, and that microarchitectural
    side effect survives. The attacker recovers it through a cache covert channel
    (Flush+Reload), turning an elusive transient value into an architectural one.
    This is a race condition: it *"may be won (i.e., reads the correct value), but
    is often lost (i.e., reads a value of 0)"*, so the attacker retries.

In the Canella et al. taxonomy this is **Meltdown-US** (user/supervisor),
Intel's *Rogue Data Cache Load* (RDCL) / "Variant 3."

## Walkthrough

The transient core of Meltdown (paper, Listing 2): an inaccessible kernel
address is loaded, raising an exception; subsequent instructions execute
out-of-order and leak the byte via an indirect access:

```asm
; rcx = kernel address, rbx = probe array
        xor   rax, rax
retry:
        mov   al, byte [rcx]   ; faulting load of kernel byte -> al
        shl   rax, 0xc         ; * 4096 (one page per possible byte value)
        jz    retry            ; if 0 was returned, retry (race lost)
        mov   rbx, qword [rbx + rax]  ; transiently touch probe[byte*4096]
```

The surrounding flow (paper, Figure 5):

1. **Suppress/handle the fault.** Either fork-and-crash (run the transient
   sequence in a child, recover in the parent) or wrap the load in an Intel TSX
   transaction so the architectural fault is suppressed.
2. **Transiently leak + encode.** Run the sequence above; the kernel byte selects
   one of 256 pages of the probe array.
3. **Decode with Flush+Reload.** After the window collapses, time a reload of each
   of the 256 probe pages with `rdtscp`; the one cached page index *is* the leaked
   byte.
4. **Repeat** byte-by-byte across the kernel/physical address range.

??? example "Reported performance (from the paper)"
    ```text
    Dump rate:   3.2 KB/s  to  503 KB/s  (depends on cache locality of target)
    With exception suppression on i7-8700K: up to ~582 KB/s, error rate ~0.003%
    Uncached targets: <10 B/s without prefetch tricks; ~3.2 KB/s with them
    Validated on Linux 2.6.32–4.13.0 (pre-KAISER), Windows 10, Android, cloud
    ```

!!! warning
    Meltdown relies on no software bug — it works on every major OS that maps the
    kernel into user address space. Kocher et al.'s Spectre is *distinct*: Spectre
    tricks the *victim* into leaking data it is authorized to access and is **not**
    mitigated by KAISER, whereas Meltdown crosses the privilege boundary directly.

## Detection

Difficult from inside the victim — Meltdown reads, it does not write. Host-side
signals are weak heuristics: tight Flush+Reload timing loops, repeated faulting
loads of kernel addresses (or high TSX-abort rates when TSX is used for
suppression), and fork-and-crash patterns.

## Mitigation

- **KAISER / KPTI (page-table isolation).** The KAISER defense — built for KASLR —
  *"inadvertently protects against Meltdown"* by not mapping kernel memory into
  user space, so kernel/physical addresses cannot be resolved at all. Shipped as
  KPTI (Linux), KVA Shadow (Windows), and equivalents. The authors stress KAISER
  *"must be deployed immediately."*
- **Hardware / microcode.** As the root cause is in hardware, later CPUs fix RDCL
  in silicon; Intel's advisory tracks affected parts and guidance.
- Residual exposure remains for the few pages KAISER must keep mapped (e.g.
  interrupt handlers).

## References

- [Meltdown: Reading Kernel Memory from User Space (Lipp et al.)](https://meltdownattack.com/meltdown.pdf)
- [Meltdown and Spectre — official site](https://meltdownattack.com/)
- [Intel: Rogue Data Cache Load / CVE-2017-5754](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/rogue-data-cache-load.html)
