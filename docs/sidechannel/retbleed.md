# Retbleed

> A Spectre-BTI variant from ETH Zurich (USENIX Security 2022) that hijacks **return instructions**: when the Return Stack Buffer underflows (Intel) or returns are mispredicted as indirect branches (AMD), `ret` speculatively follows a BTB-injected target — defeating retpoline, which itself converts indirect branches into returns.

## Mechanism

!!! note "Why it works"
    [Branch Target Injection / Spectre-BTB](spectre-btb.md) was thought to be
    contained by **retpoline**, which replaces indirect `jmp`/`call` with a
    `ret`-based thunk on the assumption that **returns are not attacker-
    steerable**. Retbleed shows that assumption is false:

    - **Intel (RSB underflow):** the Return Stack Buffer (RSB) holds a small,
      fixed number of predicted return targets. When a deep call chain causes
      the RSB to **underflow** (more `ret`s than tracked entries), the
      microarchitecture falls back to the **generic indirect-branch predictor
      (BTB)** to predict the return target. An attacker who poisoned the BTB for
      that `ret`'s address steers the speculative return to a chosen gadget.
      The authors found over a thousand such underflow-reachable `ret`
      instructions exercisable from user space via system calls.
    - **AMD (branch type confusion):** on the affected Zen parts a `ret` can be
      predicted as an **indirect branch regardless of the return-address-stack
      state**. By poisoning the predictor with an indirect `jmp` at a colliding
      address, the predictor treats the victim's `ret` as an indirect jump and
      speculatively jumps to the injected target. (AMD also exhibits
      "Phantom JMP" predictions for addresses with no branch at all,
      CVE-2022-23825.)

    Either way, the `ret` runs a speculative gadget that leaves a cache
    footprint, which is recovered with a [Flush+Reload](flush-reload.md) covert
    channel — leaking privileged (kernel) memory across the speculation window.

!!! warning "Retpoline is undermined, not just incomplete"
    Because retpoline *creates* returns to neutralize indirect branches, on
    affected CPUs it can turn a protected indirect branch into an
    **exploitable** return. Retbleed therefore breaks a mitigation that many
    kernels relied on as their primary Spectre-v2 defense.

## Walkthrough

The exploit has the same three phases as other BTI attacks; the novelty is the
**trigger** (an underflowing/confused `ret`) and the search for kernel call
sites that reach it.

```text
1. PROFILE  : find a kernel `ret` reachable from a syscall whose RSB will be
              underflowed (deep call chain), and a disclosure gadget reachable
              from a mispredicted target.
2. POISON   : from user space, train the BTB so the address of that `ret`
              (Intel) or a colliding branch (AMD) predicts the gadget address.
3. TRIGGER  : invoke the syscall; the kernel `ret` underflows the RSB
              (Intel) / is mistyped as indirect (AMD) and speculatively runs
              the gadget on secret kernel data.
4. RECOVER  : Flush+Reload the gadget's probe array to read out the leaked
              byte; repeat to scan kernel memory.
```

Confirm whether a given system is mitigated using the kernel's own report:

```console
$ cat /sys/devices/system/cpu/vulnerabilities/retbleed
Mitigation: untrained return thunk; SMT disabled
```

??? example "Affected parts and CVE mapping (per ETH Zurich comsec)"
    ```text
    Intel  : CVE-2022-29901   Core generations 6, 7, 8  (RSB underflow)
    AMD    : CVE-2022-29900   Zen 1, Zen 1+, Zen 2      (return mispredicted
                                                          as indirect branch)
    AMD    : CVE-2022-23825   "Phantom JMP" predictions (no branch present)
    Channel: Flush+Reload over a speculatively-touched probe array
    Impact : speculative arbitrary kernel-memory disclosure across protection
             boundaries; retpoline-based Spectre-v2 mitigations bypassed
    ```

## Detection

- Check `/sys/devices/system/cpu/vulnerabilities/retbleed` for the kernel's
  status string (`Vulnerable`, `Mitigation: ...`).
- As with other transient-execution attacks, there is no reliable in-band
  runtime detector; defense is the mitigation, not detection.

## Mitigation

- **Intel:** enhanced IBRS / setting IBRS around at-risk returns, plus
  **RSB stuffing** so the RSB never underflows into the BTB.
- **AMD:** the Linux **"untrained return" (jmp2ret) thunk** which routes
  returns through a safe, BTB-isolated sequence; **call-depth tracking** /
  RSB stuffing as alternatives.
- Disabling SMT removes the sibling-thread training path on affected Intel
  parts. ETH Zurich reports these mitigations carry significant overhead
  (roughly 14% on AMD, 39% on Intel; Phantom-JMP defenses substantially more).
- See also the broader [Spectre](spectre.md) /
  [Spectre-BTB](spectre-btb.md) / [RSB Poisoning](rsb-poisoning.md) family.

## References

- [Retbleed: Arbitrary Speculative Code Execution with Return Instructions (ETH Zurich comsec)](https://comsec.ethz.ch/research/microarch/retbleed/)
- [Retbleed paper, USENIX Security 2022 (PDF)](https://www.usenix.org/system/files/sec22-wikner.pdf)
- [Intel: Return Stack Buffer Underflow (INTEL-SA-00702)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/return-stack-buffer-underflow.html)
