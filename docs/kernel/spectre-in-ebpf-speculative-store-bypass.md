# Spectre-in-eBPF Speculative Store Bypass (v4)

> Defeat the eBPF verifier's Speculative Store Bypass mitigation so an unprivileged BPF program can speculatively read stale kernel memory and leak it through a side channel (CVE-2021-34556 / CVE-2021-35477).

## Mechanism

!!! note
    Spectre v4 / SSB (Speculative Store Bypass, a.k.a. store-to-load / STL) exploits the CPU's
    memory-disambiguation predictor: a load can speculatively execute **before** a logically
    earlier store to the same address completes, so it transiently returns **stale** memory
    instead of the just-written value. The eBPF verifier mitigates this by inserting a
    preempting store of a sanitizing value before a vulnerable load, so even under speculation
    the load only sees safe data. Two bugs broke that invariant. **CVE-2021-35477:** the
    preempting store "is incorrectly assumed to complete 'fast' as it only depends on the BPF
    stack frame pointer," so a dependent load can still speculate ahead of it.
    **CVE-2021-34556:** the verifier "never attempts to protect the first store operation" to a
    given uninitialized BPF stack slot, and because "the BPF stack is allocated without any
    sanitation of preexisting memory content," a later load depending on that unprotected store
    can speculatively read attacker-staged stale memory. Either way, "an unprivileged BPF
    program can obtain sensitive information from kernel memory via a side-channel."

## Walkthrough

The mitigation primitive is the BPF `nospec` instruction (`BPF_NOSPEC`), lowered to a
speculation barrier (`lfence` on x86) emitted *between* the sanitizing store and the protected
load so the load cannot speculate past it. The two CVEs are flaws in *where* that barrier (or
the sanitizing store) is placed:

- For **CVE-2021-35477**, the dependency chain through the BPF frame pointer let the
  sanitizing store be reordered after the dependent load, so the barrier no longer protected
  it.
- For **CVE-2021-34556**, the *first* write to a fresh stack slot was never sanitized at all,
  so a load reading that slot could speculatively expose whatever stale bytes were left in the
  (uninitialized) BPF stack.

The verifier-side logic lives in the SSB sanitization path in `kernel/bpf/verifier.c`.

!!! warning
    Reporter: **Piotr Krysiuk**; fixes authored by **Daniel Borkmann**. Affected: the Linux
    kernel through 5.13.7, fixed in mainline and backported to stable (e.g. the 5.4 series).
    Exact fix commit hashes are widely cited but were not fetched here, so treat specific
    hashes as unverified.

## Detection

No memory corruption occurs — this is a transient-execution info leak. The risk signal is the
presence of **unprivileged BPF program loads on an unpatched kernel** (≤ 5.13.7).

## Mitigation

- Patch to a kernel newer than 5.13.7, or apply a distro backport.
- `kernel.unprivileged_bpf_disabled = 1` removes the unprivileged-load attack surface.

## References

- [CVE-2021-34556 / CVE-2021-35477 — BPF SSB mitigation bypass (oss-security)](https://www.openwall.com/lists/oss-security/2021/08/01/3)
- [CVE-2021-34556 (CVE Details)](https://www.cvedetails.com/cve/CVE-2021-34556/)
