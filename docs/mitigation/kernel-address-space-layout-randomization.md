# Kernel Address Space Layout Randomization

> Randomize the kernel image's load address (and memory region bases) once per boot so attackers cannot hardcode the location of kernel code and data.

## Mechanism

!!! note "Why it works"
    Classic kernel exploits redirect control flow to a fixed kernel address — a
    ROP gadget, `commit_creds`, or a `set_memory_x` page. That only works if the
    attacker knows where kernel text lives, which on a non-randomized kernel is a
    build-time constant (e.g. `0xffffffff81000000`).

    KASLR (`CONFIG_RANDOMIZE_BASE`) breaks that assumption: at boot the kernel
    decompressor picks a random offset (the **slide**) and relocates the kernel
    image to `base + slide`. The invariant it tries to establish: *the address of
    any kernel symbol is a per-boot secret*, so a payload built with a guessed or
    stale address lands on the wrong page and fails (typically a crash) instead of
    a clean privilege escalation.

    On x86-64 the physical and virtual placements are randomized separately; the
    kernel virtual base is drawn from a window giving on the order of 9 bits of
    text-randomization entropy, with the slide applied at the 2 MB granularity of
    the kernel's large-page mapping. `CONFIG_RANDOMIZE_MEMORY` additionally
    randomizes the bases of the direct (physmap) mapping, vmalloc, and vmemmap
    regions. Entropy is gathered from `RDRAND`/`RDTSC` (or the i8254 timer as a
    fallback), or supplied by firmware via `EFI_RNG_PROTOCOL` / the
    `/chosen/kaslr-seed` device-tree property when booting through the EFI stub.

    Because the slide is chosen **once and never re-rolled**, KASLR is only as
    strong as the secrecy of a *single* kernel address — any reliable leak
    collapses it completely.

## Walkthrough

**1. Confirm KASLR is compiled in and active.**

```text
$ grep CONFIG_RANDOMIZE_BASE /boot/config-$(uname -r)
CONFIG_RANDOMIZE_BASE=y
$ grep CONFIG_RANDOMIZE_MEMORY /boot/config-$(uname -r)
CONFIG_RANDOMIZE_MEMORY=y
```

**2. Observe the per-boot slide.** With privileges, the runtime base of kernel
text differs across reboots:

```text
# boot A:
$ sudo grep ' _text$' /proc/kallsyms
ffffffff8a800000 T _text
# boot B (same kernel, rebooted):
$ sudo grep ' _text$' /proc/kallsyms
ffffffff9d200000 T _text

# slide = runtime _text - link-time base (CONFIG_PHYSICAL_START region)
```

**3. Disable for debugging (test machines only).** KASLR is toggled on the
kernel command line:

```text
# /etc/default/grub
GRUB_CMDLINE_LINUX="... nokaslr"     # disable
# (default, or "kaslr") leaves it enabled
```

!!! warning "One leak defeats it; KASLR is not isolation"
    KASLR raises the bar but does not stop an exploit that obtains a kernel
    address. A single info leak — `/proc/kallsyms` if unrestricted, an
    uninitialized-memory disclosure, `dmesg`, or a microarchitectural oracle —
    yields the slide and derandomizes the whole image. KASLR must be paired with
    leak-suppressing mitigations such as
    [kptr-restrict](kptr-restrict.md),
    [kallsyms-address-restriction](kallsyms-address-restriction.md), and
    [dmesg-restrict](dmesg-restrict.md).

## Detection

`CONFIG_RANDOMIZE_BASE=y` in the running config, the absence of `nokaslr` on the
cmdline (`cat /proc/cmdline`), and a kernel `_text` base that changes across
reboots all indicate KASLR is operating.

## Mitigation

(*Residual risk / bypass.*) KASLR falls to any address disclosure
(../kernel/proc-kallsyms-symbol-address-leak.md),
to brute force where re-randomization is cheap
(aslr-brute-force), and to side channels that probe the
translation structures
(../kernel/entrybleed-kpti-kaslr-bypass.md).
Finer-grained variants such as
[function-granular-kaslr](function-granular-kaslr.md) reduce the value of a
single text leak.

## References

- The Linux Kernel documentation / kernelconfig.io. *CONFIG_RANDOMIZE_BASE — Randomize the address of the kernel image (KASLR).* — <https://www.kernelconfig.io/config_randomize_base>
- LKDDB. *CONFIG_RANDOMIZE_BASE.* — <https://cateee.net/lkddb/web-lkddb/RANDOMIZE_BASE.html>
