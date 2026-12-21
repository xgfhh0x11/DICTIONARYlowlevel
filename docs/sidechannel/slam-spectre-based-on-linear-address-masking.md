# SLAM: Spectre based on Linear Address Masking

> A Spectre attack that abuses pointer-masking features (Intel LAM, AMD UAI, Arm TBI) to relax canonicality checks, making otherwise-unexploitable "unmasked" Spectre gadgets leak kernel data to userspace.

## Mechanism

!!! note "Bug class / invariant"
    Modern 64-bit CPUs add features — Intel **Linear Address Masking (LAM)**, AMD **Upper
    Address Ignore (UAI)**, Arm **Top-Byte Ignore (TBI)** — that let software stash metadata
    in the upper, "untranslated" bits of a pointer. To make this work the hardware must
    **loosen the canonicality check** that normally rejects addresses whose high bits are not
    a sign-extension of the rest. SLAM's insight is that this relaxation also weakens the
    *implicit* protection canonicality gave against a whole class of Spectre gadgets. An
    **unmasked gadget** is a common pattern where a secret value is dereferenced *directly as
    a pointer* (rather than used as an array index). Normally such a pointer is non-canonical
    and faults, limiting transient reach; with masking enabled the secret-derived pointer
    becomes "canonical enough" to be transiently followed, so the gadget speculatively loads
    secret-dependent kernel memory. The boundary that breaks is **the kernel/user data
    separation**: a security-motivated tagging feature paradoxically enlarges the universe of
    exploitable transient gadgets. On existing AMD parts the same effect is reachable via
    **CVE-2020-12965**.

## Walkthrough

High-level reproduction from VUSec's SLAM disclosure (Dec 2023).

!!! warning "Conceptual only"
    The public PoC leaked an ASCII root-password hash on a specific Linux/AMD setup. The
    description below is the logical structure, not a weaponized chain.

1. **Find an unmasked gadget in the kernel.** Identify a (very common) sequence where a value
   loaded under attacker influence is itself used as a pointer for a subsequent dependent
   load — a "pointer-chasing" gadget that masking makes transiently followable.
2. **Mistrain and speculate.** Use a standard Spectre primitive to enter the gadget
   speculatively while the masking feature suppresses the canonicality fault that would
   otherwise abort the transient load.

   ```text
   # representative logical flow, not runnable
   speculatively reach gadget                # via branch mistraining
   secret_ptr = *kernel_addr                 # secret used AS a pointer
   tmp        = *secret_ptr                  # masking lets this proceed transiently
   ```

3. **Encode through a tailored covert channel.** SLAM combines an address-translation-based
   signaling channel (which sidesteps SMAP) with a just-in-time reload buffer to turn the
   transiently-touched address into a measurable cache/TLB footprint.
4. **Reconstruct, byte by byte.** Probe the channel from userspace to recover the leaked
   bytes; the demonstration scanned and reassembled the root password hash in roughly half a
   minute.

## Detection

- **Spectre-like behavioral signatures.** Tight branch-mistraining loops combined with cache/
  TLB timing probes in a userland process are the generic tell; HPC-based detectors for
  anomalous mispredict + cache-miss bursts apply.
- **Heavy use of masked/tagged pointers** by an untrusted process, on a system where LAM/UAI/
  TBI is enabled, is an environmental risk indicator.
- The leak itself is micro-architectural and invisible to data-flow EDR; detection is
  heuristic and timing-based rather than content-based.

## Mitigation

- **Disable the masking feature until hardened.** Linux disabled LAM by default following the
  disclosure; not enabling LAM/UAI/TBI removes the relaxed-canonicality precondition.
- **Pair LAM with Intel LASS** (Linear Address Space Separation) so user-mode access to kernel
  addresses faults early, cutting off the cross-domain gadget.
- **Existing Spectre defenses** (branch-predictor hardening: IBRS/eIBRS, retpoline, and gadget
  removal/serialization in the kernel) reduce reachability of the mistraining primitive; AMD
  pointed to its Spectre v2 guidance and CVE-2020-12965.
- **Kernel hardening** to eliminate unmasked pointer-dereference gadgets in sensitive paths.

## References

- [SLAM: Spectre based on Linear Address Masking (VUSec project page)](https://www.vusec.net/projects/slam/)
- [oss-security: SLAM disclosure (CVE-2020-12965, affected CPUs)](https://seclists.org/oss-sec/2023/q4/260)
- [New SLAM attack steals sensitive data from AMD, future Intel CPUs (BleepingComputer)](https://www.bleepingcomputer.com/news/security/new-slam-attack-steals-sensitive-data-from-amd-future-intel-cpus/)
