# Meltdown-PK

> Transiently bypasses Intel Memory Protection Keys for Userspace (PKU/MPK): a faulting access to a key-protected page still speculatively forwards its data, defeating PKRU read- and write-disable bits even when the attacker cannot execute `wrpkru`.

## Mechanism

!!! note "Why it works"
    Intel **Memory Protection Keys for Userspace (PKU**, a.k.a. **MPK)** — first on
    Skylake-SP server CPUs — lets a process change a page's access permissions
    **directly from user space**, without a syscall or TLB flush. Each page is
    tagged with a 4-bit protection key; the per-thread **PKRU** register holds, for
    each key, an *access-disable* and a *write-disable* bit. Toggling permissions
    is just a `wrpkru`. This makes PKU attractive for cheap in-process isolation
    (e.g. sandboxing a library away from a secret region in the same address space).

    The catch: PKRU enforcement, like ordinary page permissions, is checked
    **lazily**. A load to a PKU-protected page **must** raise a `#PF`, but on
    affected Intel cores the value is **transiently forwarded** to dependent
    instructions *before* the fault retires. Canella et al. ("A Systematic
    Evaluation of Transient Execution Attacks and Defenses") name this
    **Meltdown-PK** and show it bypasses **both read and write isolation**
    provided by PKU.

    The key property — and what makes it dangerous for in-process sandboxes:

    > "Meltdown-PK works if an attacker has code execution in the containing
    > process, **even if the attacker cannot execute the `wrpkru` instruction**
    > (e.g., blacklisting)."

    So a sandbox that blocks `wrpkru` to keep untrusted code from re-enabling a
    protected region is **not sufficient**: the untrusted code transiently reads
    the protected data anyway. And unlike cross-privilege Meltdown variants,
    Canella et al. note there is **no software workaround** — PKRU is enforced
    entirely in hardware within one privilege level.

## Walkthrough

The authors' proof-of-concept: create a mapping, use PKU to revoke both read and
write, confirm the architectural fault, then leak the bytes transiently.

??? example "Conceptual Meltdown-PK leak"
    ```c
    // 1. Map a page and stash a secret while still accessible.
    char *p = mmap(...);
    strcpy(p, "SECRET");

    // 2. Use PKU to remove BOTH read and write access (no syscall needed).
    pkey_mprotect(p, 4096, PROT_READ | PROT_WRITE, key);
    wrpkru(disable_access(key));     // PKRU access-disable + write-disable

    // 3. Architecturally, any access now faults:
    //    char c = *p;   ->   #PF (as expected)

    // 4. Transiently, the value is still forwarded before the fault retires:
    flush(probe);
    TRANSIENT {
        uint8_t v = *(volatile uint8_t *)p;   // #PF pending; value forwarded
        (void)probe[v * 4096];                // encode into cache
    }
    uint8_t leaked = reload_index(probe);     // Flush+Reload recovers "S",...
    ```

    > "protected memory accesses produce a `#PF`. However, our proof-of-concept
    > manages to leak the data via an adversarial transient instruction sequence
    > with a Flush+Reload covert channel."

The covert channel is plain [Flush+Reload](flush-reload.md): the transient byte
selects one line of a 256-entry probe array, decoded afterward by timing.

## Detection

There is no dedicated `sysfs` vulnerability file for Meltdown-PK; it shares the
fate of the broader Meltdown (`/sys/devices/system/cpu/vulnerabilities/meltdown`)
class. From the victim's side a PKU-based sandbox cannot observe the transient
read at all — the architectural fault that *would* be its only signal never has
to fire for the attacker (the transient sequence handles/suppresses it).

## Mitigation

Canella et al. report Meltdown-PK was demonstrated on an **Amazon EC2 C5
(Skylake-SP)** instance running Ubuntu 18.04 with PKU support. Mitigations:

- **Address-space isolation** (per Intel): keep the secret out of the attacker's
  address space entirely, rather than relying on PKU within one address space —
  there is no in-process software fix on affected silicon.
- **Silicon fix:** recent **Meltdown-resistant CPUs enumerating `RDCL_NO` plus
  PKU support** mitigate Meltdown-PK in hardware, bounding what transient
  execution can reveal.
- General Meltdown-type defenses (preventing the fault from forwarding data) also
  cover this variant where present.

## References

- [Canella et al., A Systematic Evaluation of Transient Execution Attacks and Defenses (USENIX Security 2019)](https://www.usenix.org/conference/usenixsecurity19/presentation/canella)
- [Canella et al. (arXiv:1811.05441) — full text, Sec. 4.6 Meltdown-PK](https://arxiv.org/abs/1811.05441)
- [Intel: Memory Protection Keys / PKU documentation](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00161.html)
