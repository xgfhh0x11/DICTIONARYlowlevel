# Force randomization for images (Mandatory ASLR)

> A Windows Exploit Protection / EMET setting that forces relocation of executable images that did not opt in to ASLR via /DYNAMICBASE.

## Mechanism

!!! note "The invariant being restored"
    [ASLR](address-space-layout-randomization.md) only protects a module if that module is actually loaded at a randomized base. The PE loader normally randomizes only images flagged `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (set by the `/DYNAMICBASE` linker option). A single legacy DLL or EXE compiled *without* `/DYNAMICBASE` therefore lands at its fixed preferred base on every boot — and one predictable module is enough to supply return-to-libc / ROP gadgets at known addresses, defeating ASLR for the whole process. Mandatory ASLR closes this gap by **forcing the memory manager to rebase non-opted-in images** as they are mapped, so an attacker can no longer rely on any image being where the linker placed it.

In Windows this is exposed as **"Force randomization for images (Mandatory ASLR)"** in Windows Defender Exploit Protection (the successor to [EMET](emet.md)), and historically as EMET's `ForceRelocateImages`. It can be configured system-wide or per-executable; in the Exploit Protection XML the per-app form is `<ASLR ForceRelocateImages="true" />`.

!!! warning "Forced rebasing alone has no entropy"
    Microsoft's documentation is explicit: when the memory manager forcibly rebases a non-ASLR image, *the rebase itself carries no entropy* and can land at a predictable location. To get a randomized base, Mandatory ASLR must be paired with **Randomize memory allocations (Bottom-up ASLR)**, which adds entropy to bottom-up allocations. On 64-bit processes that bottom-up entropy can be substantially larger — see [High Entropy ASLR](high-entropy-aslr.md).

## Walkthrough

Conceptual reproduction of why the setting matters, drawn from the Microsoft Exploit Protection reference:

1. A target process loads a mix of modules; most are `/DYNAMICBASE` and randomized, but one legacy DLL is not.
2. Because the non-ASLR DLL maps at its fixed preferred base, an attacker who controls a memory-corruption primitive knows the exact address of executable bytes in that DLL.
3. The attacker builds a return-to-libc or ROP chain entirely out of gadgets from that predictable module — no info leak required.
4. With Mandatory ASLR enabled, the loader instead force-rebases that DLL, and (with Bottom-up ASLR) places it at a randomized address, removing the reliable gadget source.

## Detection

- This is a preventive control rather than a detector, but **audit-style telemetry** exists around it: enabling related mitigations in audit mode surfaces images that *would* have been forcibly relocated, which is a useful inventory of non-ASLR binaries in the estate.
- Watch for **compatibility failures** (load errors, crashes) after enabling the setting; these usually indicate a module that hard-codes its base address or shares memory expecting a fixed layout.
- Process-creation logs showing repeated crashes of a specific image immediately after policy rollout point to an incompatible binary.

## Mitigation

- **Enable system-wide where compatible.** Mandatory ASLR is *not* on by default (it can break programs that assume a fixed base), so it must be opted into, ideally after audit-mode evaluation.
- **Always pair with Bottom-up ASLR** so rebasing gains real entropy; on 64-bit, allow [High Entropy ASLR](high-entropy-aslr.md) for the largest variance.
- **Prefer fixing the root cause:** recompile in-house binaries with `/DYNAMICBASE` (and `/HIGHENTROPYVA`) so forced rebasing is unnecessary.
- **Roll out per-application** via Exploit Protection XML for high-risk targets (browsers, Office, PDF readers) when a global policy is too disruptive.

See also [Position-independent executable](position-independent-executable.md) for the analogous Linux concept of making the main image itself relocatable.

## References

- [Exploit protection reference — Force randomization for images (Mandatory ASLR) — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
- Customize exploit protection — Microsoft Learn
