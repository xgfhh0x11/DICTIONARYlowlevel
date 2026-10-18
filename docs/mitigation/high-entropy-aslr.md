# High Entropy ASLR (HEASLR)

> Windows 64-bit bottom-up randomization that uses the full 64-bit address space to add far more entropy to image and allocation bases than 32-bit ASLR can.

## Mechanism

!!! note "Why entropy is the security property"
    [ASLR](address-space-layout-randomization.md) only resists brute force and guessing in proportion to the number of bits of *entropy* in a randomized base. On 32-bit Windows the usable address space is so small that only a handful of bits can be randomized, which is why classic ASLR could sometimes be defeated by spraying or brute force. High Entropy ASLR (HEASLR) exploits the vastly larger 64-bit virtual address space: a 64-bit process can have its bottom-up allocations (heaps, stacks, and rebased images) placed with **up to 24 bits of additional entropy — roughly 1 TB of variance** per Microsoft's documentation. More entropy means an attacker with no information leak faces an exponentially larger search space, making guess-and-brute-force strategies impractical.

HEASLR is requested at link time with the **`/HIGHENTROPYVA`** option, which sets a PE header flag (`IMAGE_DLLCHARACTERISTICS_HIGH_ENTROPY_VA`) telling a 64-bit-aware kernel that the image is safe to place anywhere in the 64-bit space. It is **enabled by default for 64-bit images** in modern toolchains, but only takes effect when `/DYNAMICBASE` is also set (ASLR must be on for high-entropy placement to mean anything). It is ignored for 32-bit images. In Exploit Protection terms, HEASLR is the high-entropy mode of **Randomize memory allocations (Bottom-up ASLR)**; the "Don't use high entropy" toggle disables it.

## Walkthrough

Conceptual reproduction of the benefit, from the Microsoft `/HIGHENTROPYVA` and Exploit Protection references:

1. A 64-bit process opts into ASLR (`/DYNAMICBASE`) and high-entropy placement (`/HIGHENTROPYVA`, the default).
2. At load and allocation time the kernel chooses bases from the wide 64-bit range rather than the cramped low 4 GB, adding ~24 bits of entropy to bottom-up allocations.
3. An attacker holding only a corruption primitive — but no pointer leak — must guess a base out of an enormous range; repeated guesses are statistically hopeless and, in a hardened process, crash the target instead of succeeding.
4. The remaining realistic path for the attacker is an info leak, which is precisely what high entropy forces them to invest in.

!!! warning "Pointer-truncation incompatibility"
    Some applications store pointers in 32-bit variables, assuming every base sits below 4 GB. Such code breaks under high-entropy 64-bit bases, which is why Windows provides a per-app "Don't use high entropy" option to fall back to lower-entropy bottom-up randomization.

## Detection

- HEASLR is a preventive property, not a runtime detector. The relevant *posture* signal is **binary auditing**: enumerate shipped EXEs/DLLs and flag images missing the high-entropy VA / dynamic-base PE characteristics (tools such as BinSkim or hardening linters report this).
- Crashes shortly after enabling/forcing high entropy on a legacy app indicate pointer-truncation incompatibility rather than an attack.

## Mitigation

- **Build 64-bit with `/HIGHENTROPYVA` and `/DYNAMICBASE`** (both default in modern MSVC) so images receive maximum-entropy randomized bases.
- **Keep Bottom-up ASLR high-entropy enabled** in Exploit Protection; only fall back to "Don't use high entropy" for confirmed pointer-truncation incompatibilities.
- **Pair with [Force randomization for images (Mandatory ASLR)](force-randomization-for-images.md)** so even non-opted-in modules are rebased — without it, a single fixed-base legacy DLL undermines the entropy gain.
- **Prefer 64-bit builds** for security-sensitive software; the entropy advantage is fundamentally unavailable to 32-bit images.

For the kernel-side analogue of increasing randomization strength, see [Kernel ASLR](kernel-address-space-layout-randomization.md).

## References

- [/HIGHENTROPYVA (Support 64-Bit ASLR) — Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/reference/highentropyva-support-64-bit-aslr?view=msvc-170)
- [Exploit protection reference — Randomize memory allocations (Bottom-up ASLR) — Microsoft Learn](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
