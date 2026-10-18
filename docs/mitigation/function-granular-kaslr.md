# Function Granular KASLR

> Per-function reordering of kernel `.text` at boot so a single leaked code address no longer reveals the layout of the whole kernel.

## Mechanism

Standard KASLR randomizes only the kernel's load *base*: once an attacker leaks any single kernel code address (via an info leak), the offset to every other function is fixed and the entire gadget set is recovered. FGKASLR (Function Granular KASLR, `CONFIG_FG_KASLR`, written by Kristen Carlson Accardi) shrinks this win. At build time `-ffunction-sections` places every function in its own `.text.*` section. During boot, after decompression, the kernel parses its own ELF, randomly shuffles the individual function sections, fixes up relocations, and lays them out at new positions.

!!! note "Invariant enforced"
    Knowing one function's runtime address no longer determines any other function's address. Entropy is raised from "guess the base" to "guess each function's slot," so leaking a single pointer no longer trivially derandomizes the kernel for code-reuse / ROP.

A fixed `.text` head (early assembly) stays unrandomized, and per-function alignment (16 bytes on x86_64) means the low address bits remain predictable, slightly reducing entropy.

## Walkthrough

FGKASLR is x86_64-only for the kernel. Enable it in the kernel config:

```text
CONFIG_FG_KASLR=y
# selected automatically for x86_64; for modules on other arches:
CONFIG_MODULE_FG_KASLR=y
```

Modules are randomized by shuffling their sections at load time; the module must be built with `-ffunction-sections`.

Boot-time controls (FGKASLR layers on top of KASLR):

```text
nokaslr        # disables KASLR entirely -> also disables FGKASLR
nofgkaslr      # disables only the function-granular shuffle, KASLR stays on
```

To observe that function ordering is no longer monotonic, compare the runtime symbol addresses across two boots (requires sufficient privilege / `kptr_restrict` relaxed):

```sh
sudo cat /proc/kallsyms | sort | head
# reboot, repeat -- with FGKASLR the *relative* ordering of functions changes,
# not merely a constant base shift as with plain KASLR.
```

!!! warning "Costs"
    `-ffunction-sections` plus extra relocations grows the compressed image by roughly 15% and the vmlinux ELF by ~3%. Boot time increases by about one second, and extra heap is needed during decompression (released afterward), so the feature may be unsuitable for very low-memory systems.

## Mitigation

FGKASLR raises the cost of converting a single pointer leak into a full ROP chain, but it does not stop an attacker who can leak *many* addresses or read kernel memory directly. It is complementary to base KASLR, `kptr_restrict`, and pointer hashing rather than a replacement.

## References

- [Function Granular KASLR — LWN.net](https://lwn.net/Articles/824307/)
- [PATCH v6 kspp-next 00/22] Function Granular KASLR (Accardi/Lobakin)](https://patchwork.kernel.org/project/linux-kbuild/cover/20210831144114.154-1-alexandr.lobakin@intel.com/)
