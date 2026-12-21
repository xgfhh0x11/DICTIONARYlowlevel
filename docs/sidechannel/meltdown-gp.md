# Meltdown-GP

> Variant 3a / Rogue System Register Read (CVE-2018-3640): transiently read privileged system registers (MSRs, control/segment registers) whose access should raise a #GP — leaking the value in the window before the general-protection fault retires.

## Mechanism

!!! note "Why it works"
    Many system registers — model-specific registers (MSRs) read with
    `rdmsr`, control registers, debug registers, and certain segment/descriptor
    state — are only architecturally accessible at privilege level 0 (or via a
    privileged instruction). An unprivileged read of such a register
    architecturally raises a **general-protection exception (#GP)**.

    Meltdown-GP is the `#GP` leaf of the Canella et al. transient-execution
    taxonomy ("Meltdown-GP / System Register Bypass"). Its invariant is the same
    as every Meltdown-type effect: **the #GP exception is handled lazily**. After
    the CPU determines the access is illegal, it still **transiently forwards the
    register's value** to dependent instructions and lets them encode it into
    microarchitectural state, before the fault retires and squashes the
    architectural result.

    Intel describes the underlying issue (INTEL-SA-00115) as: *"Systems with
    microprocessors utilizing speculative execution and that perform speculative
    reads of system registers may allow unauthorized disclosure of system
    parameters to an attacker with local user access via a side-channel
    analysis."* ARM first documented the same effect as **Variant 3a (V3a)** in
    its *Cache Speculation Side-channels* whitepaper.

The value leaked is **system register state**, not arbitrary memory. That makes
Meltdown-GP lower-severity than memory-reading Meltdown (CVSS 4.3 Medium,
`AV:L/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N`): it discloses configuration/parameter
bits (e.g. the contents of MSRs that an attacker should not be able to read),
which can, among other things, defeat KASLR-style secrecy assumptions or expose
state useful for chaining further attacks.

## Walkthrough

A privileged system-register read is performed transiently, and the value is
encoded into a [Flush+Reload](flush-reload.md) oracle before the #GP retires:

```c
// Conceptual Meltdown-GP (Variant 3a). Real PoCs: https://transient.fail/
// Reading this MSR/control reg from CPL>0 architecturally raises #GP.
// Run inside a fault-suppression harness (signal handler, or the shadow of a
// mispredicted branch / TSX transaction) so the window stays open.
uint64_t v = __read_privileged_register();   // transient: #GP pending, value forwarded
(void)probe[(v & 0xff) * 4096];              // encode low byte into cache state
// decode: time probe[i*4096]; fastest line index == leaked byte
```

1. **Issue the privileged read** (`rdmsr`, or a read of a control/segment
   register not accessible at the current privilege level) → #GP is raised but
   deferred.
2. **Transiently encode** the forwarded register byte into a 256-entry probe
   array during the pre-#GP window.
3. **Decode with Flush+Reload** — the cached probe line reveals the leaked byte;
   repeat byte-by-byte to reconstruct the register.

??? example "Classification / disclosure facts"
    ```text
    Taxonomy leaf : Meltdown-GP  (exception = #GP, general protection)
    Aliases       : Variant 3a, Rogue System Register Read (RSRR / RSRE)
    CVE           : CVE-2018-3640
    Advisory      : INTEL-SA-00115
    CVSS 3.0      : 4.3 Medium  (AV:L/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N)
    Origin        : ARM "Cache Speculation Side-channels" whitepaper (Variant 3a);
                    Intel x86-based systems affected.
    Leaked        : system register state (MSRs / control / segment registers),
                    not arbitrary memory.
    ```

## Detection

No reliable victim-side architectural trace — the illegal read leaves no
committed result. Host/static heuristics: unprivileged code that issues `rdmsr`
or privileged-register reads inside fault-suppression or branch-misprediction
harnesses, paired with tight Flush+Reload timing loops.

## Mitigation

- **CPU microcode update.** Unlike memory-reading Meltdown, Variant 3a is fixed
  purely by **Intel microcode** — *"It will be solved by using CPU Microcode
  updates, without help from Operating System software"* — though deployment is
  delivered via BIOS/firmware (and/or early-boot microcode loading). The
  `intel-microcode` 3.20180703.1 / 3.20180807a.1 releases shipped the fixes.
- **KPTI is irrelevant here:** Meltdown-GP does not read kernel *memory* across
  the user/kernel mapping; page-table isolation does not address speculative
  system-register reads. The microcode mitigation is the correct fix.

## References

- [Rogue System Register Read / CVE-2018-3640 / INTEL-SA-00115 (Intel)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/rogue-system-register-read.html)
- [A Systematic Evaluation of Transient Execution Attacks and Defenses (Canella et al., USENIX Security 2019)](https://gruss.cc/files/transientsok.pdf)
- [arXiv:1811.05441 — A Systematic Evaluation of Transient Execution Attacks and Defenses](https://arxiv.org/abs/1811.05441)
- [transient.fail — classification tree and proofs-of-concept](https://transient.fail/)
