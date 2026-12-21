# SLAM

> SLAM (VUSec, S&P 2024) — "Spectre based on Linear Address Masking" — abuses upcoming address-ignore features (Intel LAM, AMD UAI, Arm TBI) to exploit otherwise-unexploitable "unmasked" Spectre gadgets and leak via a TLB Evict+Reload channel.

## Mechanism

Classic Spectre mitigations assume that a useful disclosure gadget must *mask* a secret down to a few bits before using it (e.g. `array[secret & 0xff]`), because only a small, attacker-controlled index is reachable as a valid pointer. SLAM observes that **address-masking CPU features remove exactly that constraint**: Linear Address Masking (Intel LAM), Upper Address Ignore (AMD UAI), and Top-Byte Ignore (Arm TBI) tell the CPU to *ignore* upper pointer bits before translation, loosening canonicality checks so that a pointer carrying high-entropy secret bits in its upper bytes is still dereferenced.

!!! note
    The invariant SLAM breaks is that **a secret used directly as a pointer (`**secret`, an "unmasked" gadget) was previously a non-gadget** because the resulting noncanonical address faulted before any cache/TLB footprint formed. With LAM/UAI/TBI enabled, those upper bits are masked away by hardware, the dereference *succeeds* during transient execution, and the secret now influences which translation occurs. SLAM pairs this with the BHI (Branch History Injection) Spectre variant to mistrain the branch predictor and reach the gadget. The leak is read out not through a data-cache channel but through the **TLB: an Evict+Reload covert channel** using 4 KB entries and an L1-vs-L2 hit distinction, which sidesteps SMAP and gives a low-noise signal. VUSec's gadget scanner found "tens of thousands" of unmasked gadgets in the Linux kernel, "at least hundreds practically exploitable" — gadgets that, unlike masked ones, escape deployed Spectre mitigations.

## Walkthrough

SLAM is an end-to-end transient-execution exploit; the steps below are the conceptual pipeline (see the paper/PoC for the concrete code).

1. **Find an unmasked gadget.** Scan the target (e.g. the Linux kernel) for code that dereferences attacker-influenced, secret-bearing pointers without masking the upper bits.
2. **Reach it speculatively (BHI).** Mistrain the branch history so the victim transiently executes the gadget on an out-of-bounds / attacker-chosen path.
3. **Dereference under masking.** With LAM/UAI/TBI active, the noncanonical secret-bearing pointer is *accepted* transiently — the upper bits are ignored, the translation proceeds, and a TLB entry is touched as a function of the secret.
4. **Read out via TLB Evict+Reload.** Pre-evict the relevant TLB set, let the transient access install one entry, then time-probe to see which 4 KB page translated (L1 TLB hit vs. L2 TLB hit), recovering secret bits with "just-in-time reload buffer and sliding techniques."
5. **Repeat and reassemble.** Iterating the disclosure primitive reconstructs full secrets; VUSec demonstrated leaking the **root password hash from kernel memory** on an emulated-LAM Ubuntu system in roughly half a minute (and "within minutes" end-to-end).

??? example "Why an unmasked gadget becomes exploitable under LAM"
    ```c
    // Classic MASKED gadget — index is bounded, low entropy, mitigations cope:
    char leak = probe[(secret & 0xFF) * 4096];

    // UNMASKED gadget — secret used directly as a pointer:
    char *p   = (char *) secret;   // upper bytes carry high-entropy secret bits
    char leak = *p;                // pre-LAM: noncanonical -> faults, no footprint
                                   // with LAM/UAI/TBI: upper bits ignored ->
                                   //                    dereference SUCCEEDS,
                                   //                    secret-dependent TLB fill
    ```
    SLAM then resolves which translation occurred via a TLB Evict+Reload timing test rather than a data-cache Flush+Reload, which is what lets it work across the SMAP boundary. Compare with [../sidechannel/spectre.md](spectre.md) and the BHI/branch-history vector in [../sidechannel/spectre-btb.md](spectre-btb.md).

## Detection

SLAM is a transient-execution attack and leaves no architectural trace in the victim. The practical "detection" surface is the *gadget inventory*: VUSec's scanner enumerates unmasked dereference gadgets, so kernel/codebase maintainers can locate and neutralize the patterns that become exploitable once address masking ships.

## Mitigation

!!! warning
    SLAM is most dangerous on *future* CPUs that ship LAM/UAI; some existing AMD parts are already affected (tracked under CVE-2020-12965). Enabling an address-masking feature on a vulnerable core *adds* attack surface.

- **Intel:** plans to deploy LAM together with LASS (Linear Address Space Separation) guidance so masked-but-untrusted addresses are not silently translated.
- **Linux:** patched to disable LAM by default pending further guidance.
- **Arm:** published an advisory on TLB-based side-channel defenses for TBI.
- **AMD:** directs users to existing Spectre v2 mitigations.
- **Software:** eliminate unmasked gadgets (mask or canonicality-check secret-derived pointers before dereference) so the LAM relaxation cannot be turned into a disclosure primitive.

## References

- [Leaky Address Masking: Exploiting Unmasked Spectre Gadgets with Noncanonical Address Translation (S&P 2024)](https://download.vusec.net/papers/slam_sp24.pdf)
- [SLAM project page (VUSec)](https://www.vusec.net/projects/slam/)
- [SLAM PoC repository](https://github.com/vusec/slam)
