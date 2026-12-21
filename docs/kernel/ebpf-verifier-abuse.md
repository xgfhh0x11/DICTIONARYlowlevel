# eBPF verifier abuse

> Find a bug where the verifier's tracked register bounds diverge from the real runtime value, then build OOB pointer arithmetic on a BPF map to obtain arbitrary kernel read/write.

## Mechanism

!!! note
    The BPF verifier statically proves a program is safe before load. For each register it
    tracks scalar bounds — `umin_value`/`umax_value`, `smin_value`/`smax_value`, plus 32-bit
    variants — and a **tnum** `var_off` (`{mask, value}`: bits set in `mask` are unknown).
    It forbids loops/back-edges and pointer comparisons, allows only scalars added to
    pointers, and requires pointer arithmetic to stay within a map's safe bounds. The whole
    class of verifier exploits comes down to one invariant break: **make a scalar's tracked
    bounds disagree with its true runtime value** (verifier thinks `R = 0`, runtime
    `R = 1`), then use that register as the offset against a BPF map value/array pointer so
    the verifier believes the access is in-bounds while it is actually out of bounds.

## Walkthrough

The generic primitive build, as in chompie1337's "Kernel Pwning with eBPF: a Love Story":

1. Trigger the verifier bug to obtain a "0-but-really-1" register.
2. Use it in pointer arithmetic on a map value/array -> OOB **read** and OOB **write**
   over map memory.
3. Leak a kernel pointer through a map value, compute the kernel base.
4. Overwrite a target — classically the `cred` struct (set uid 0) or `modprobe_path`.

Infrastructure: the `bpf()` syscall (`BPF_MAP_CREATE`, `BPF_MAP_UPDATE_ELEM`,
`BPF_MAP_LOOKUP_ELEM`) and the `map_lookup_elem` helper to obtain pointers to map values.

!!! warning
    The worked example in that blog is **CVE-2021-3490** (ALU32 bitwise bounds), not the
    separate ZDI CVE-2020-8835. See the dedicated entries for each specific verifier bug;
    this note covers the reusable exploitation *pattern*.

## Mitigation

`sysctl kernel.unprivileged_bpf_disabled=1` (or `BPF_UNPRIV_DEFAULT_OFF`) blocks unprivileged
loading. Constant blinding (`net.core.bpf_jit_harden`) and read-only JIT pages harden the
post-exploitation step. Each underlying verifier bug is fixed individually as bounds-tracking
corrections in `kernel/bpf/verifier.c`.

## References

- [Kernel Pwning with eBPF: a Love Story (chompie1337)](https://chomp.ie/Blog+Posts/Kernel+Pwning+with+eBPF+-+a+Love+Story)
- [NVD - CVE-2021-3490 (worked example)](https://nvd.nist.gov/vuln/detail/CVE-2021-3490)
- [ZDI: CVE-2020-8835 (separate verifier bug, cross-reference)](https://www.thezdi.com/blog/2020/4/8/cve-2020-8835-linux-kernel-privilege-escalation-via-improper-ebpf-program-verification)
