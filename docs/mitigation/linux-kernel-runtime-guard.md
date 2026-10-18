# Linux Kernel Runtime Guard

> An out-of-tree loadable kernel module (LKRG) that post-detects unauthorized changes to the running kernel and to process credentials, then optionally responds — a defense-in-depth tripwire layered on top of an unmodified kernel.

## Mechanism

!!! note "Why it works"
    Most kernel mitigations harden *before* compromise (KASLR, SMEP, CFI). LKRG
    occupies a different niche: it assumes an exploit may still succeed and aims to
    "post-detect and hopefully promptly respond to unauthorized modifications to
    the running Linux kernel." It rests on two invariants that legitimate kernel
    operation preserves but exploits routinely violate:

    - **Integrity invariant.** The kernel's own code (`.text`), critical read-only
      data, and CPU control state are *stable at runtime*. LKRG snapshots and hashes
      these regions and re-validates them periodically and on key events; any drift
      (a patched function, a flipped `CR0.WP` / `CR4.SMEP` bit, a hooked syscall
      table) signals tampering. This is the integrity-checking (kint) component.

    - **Credentials invariant.** A task's privilege (uid/gid, capabilities, LSM
      label) only changes through sanctioned paths. LKRG tracks per-task credential
      state and, when the kernel is about to act on credentials, checks them against
      its shadow record — catching the classic "exploit overwrote `cred` to uid 0"
      escalation *before* the kernel grants access. This is the exploit-detection
      (process-integrity, pint) component.

    Because it only relies on these invariants, LKRG is a **module, not a patch**:
    "it can be built for and loaded on top of a wide range of mainline and distros'
    kernels, without needing to patch those." It supports x86-64, 32-bit x86,
    AArch64 (ARM64) and 32-bit ARM.

## Walkthrough

**1. Build and load the module.** LKRG ships as `lkrg.ko`:

```text
$ sudo apt install build-essential libelf-dev linux-headers-$(uname -r)
$ make
$ sudo insmod lkrg.ko
$ dmesg | grep -i lkrg
[ ... ] LKRG: Loaded; integrity & exploit detection active
```

**2. Tune enforcement via the `lkrg.*` sysctls.** Each violation class has a 0–2
enforcement level — 0 = log only, 1 = selective response (kill task / restore
state), 2 = kernel panic:

```text
# how to act on global kernel integrity violations:
$ sudo sysctl lkrg.kint_enforce=1
# how to act on process-credential violations:
$ sudo sysctl lkrg.pint_enforce=2
# response to SMEP bit being cleared:
$ sudo sysctl lkrg.smep_enforce=2
# periodic integrity-check interval (seconds, 5..1800):
$ sudo sysctl lkrg.interval=15
# force an immediate global integrity check:
$ sudo sysctl lkrg.trigger=1
```

??? example "Detecting a simulated kernel-integrity violation"
    With `lkrg.kint_enforce=1`, an attempt to clear write-protect and patch a
    kernel function is caught at the next validation pass:

    ```text
    [ ... ] LKRG: ALERT: Kernel code modification detected!
    [ ... ] LKRG: Hash mismatch in .text region <addr>
    [ ... ] LKRG: Enforcing policy (kint_enforce=1): restoring / responding
    ```

!!! warning "Detection, not prevention — and tunable"
    LKRG is fundamentally *post-detection*: it catches modifications and bad
    credentials after they occur, racing to respond before the kernel acts on them.
    Upstream advises starting with "mild enforcement and only enabling stricter
    enforcement once you've confirmed you are not seeing false positives," since the
    project is still labelled experimental and false positives are possible. Set
    `*_enforce=2` (panic) only after validating on your workload.

## Detection

LKRG *is* a detection tool; its own output (the dmesg `LKRG: ALERT` lines, and the
`lkrg.*` sysctl state) is the signal. Tampering with or unloading LKRG itself is a
known limitation — pair it with module-loading restrictions.

## Mitigation

(*Residual risk / bypass.*) LKRG validates known invariants on a timer and at
hook points, so an exploit that does its damage and reverts state *between*
validation passes, or that targets state LKRG does not cover, can evade it.
Sophisticated attackers may also attempt to disable LKRG before triggering the
payload. It complements — does not replace — in-tree hardening such as
[strict kernel RWX](strict-kernel-rwx.md) and
[grsecurity/AUTOSLAB](grsecurity-autoslab.md).

## References

- Openwall. *LKRG - Linux Kernel Runtime Guard (project site).* —
  <https://lkrg.org/>
- lkrg-org. *LKRG source, build and sysctl reference (GitHub).* —
  <https://github.com/lkrg-org/lkrg>
