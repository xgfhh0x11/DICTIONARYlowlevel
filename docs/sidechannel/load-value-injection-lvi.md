# Load Value Injection / LVI (CVE-2020-0551)

> The "reverse Meltdown": instead of leaking secrets *out* of a victim, a faulting or assisting load in the victim transiently receives **attacker-injected data** from a microarchitectural buffer, hijacking the victim's transient control/data flow. Primary target: Intel SGX. Tracked as INTEL-SA-00334.

## Mechanism

!!! note
    Meltdown-type and MDS-type attacks (see [./foreshadow-l1-terminal-fault.md](foreshadow-l1-terminal-fault.md)
    and [./microarchitectural-data-sampling.md](microarchitectural-data-sampling.md))
    exploit that a **faulting/assisting load** can transiently forward stale data
    from a microarchitectural buffer (store buffer, line-fill buffer, load ports)
    to dependent instructions — leaking data *outward*. LVI **inverts** this: the
    invariant it exploits is that the attacker can **prime those same buffers
    with chosen values**, then arrange for a *victim* load to fault or take a
    microcode assist so that the victim's load transiently consumes the
    **injected** value instead of its real operand. Dependent transient
    instructions in the victim then compute on attacker-controlled data — for
    example dereferencing an injected pointer — turning the victim into a
    confused-deputy disclosure gadget. Because the injection happens *inside* the
    victim's transient window, defenses that only flush buffers on domain
    transition (the usual Meltdown/MDS mitigation) do not stop it.

## Walkthrough

High-level, drawn from Intel's advisory/technical documentation and the LVI paper.

1. **Fill a buffer with the injected value.** The attacker primes a
   microarchitectural buffer (e.g., store buffer / fill buffer / load port) with
   a chosen value that should later be forwarded.

2. **Induce a faulting/assisting victim load.** The attacker arranges conditions
   (page-fault, assist, or abort on the victim's load) so the victim load does
   not get its real value and instead transiently picks up the injected one.

```text
attacker: prime buffer with VALUE  ->  victim load faults/assists  ->
          victim transiently uses VALUE  ->  victim "gadget" leaks via cache
```

3. **Drive a victim gadget.** The injected value steers a subsequent victim
   transient operation (e.g., an indirect access) whose microarchitectural
   side effect encodes a secret.

4. **Recover via a covering channel.** The attacker reads back the encoded secret
   with a cache channel such as [./flush-reload.md](flush-reload.md).

??? example "Reported scope (Intel / KU Leuven & Bitdefender, March 2020)"
    ```
    Name:     Load Value Injection (LVI)
    CVE:      CVE-2020-0551   Advisory: INTEL-SA-00334   CVSS: ~5.6 (Medium)
    Inverts:  Meltdown/MDS (injects values rather than leaking them)
    Target:   primarily Intel SGX enclaves; trusted OS/VMM reduces practicality
    Buffers:  store buffer, line-fill buffer, load ports
    ```

!!! warning
    LVI is powerful but **hard to exploit** outside the SGX threat model: it
    requires a victim gadget and significant control. Where the OS and VMM are
    trusted, Intel assessed real-world practicality as limited — but inside SGX,
    where the OS is untrusted, it is the relevant boundary.

## Detection

- Transient-execution attacks leave **no architectural log artifact**; do not
  expect signature detection of the injection.
- For SGX deployments, ensure builds use the LVI-mitigating toolchain and
  **attest** the enclave's TCB/microcode level so a downgraded, unmitigated
  enclave is rejected at attestation.
- Behavioral hunting (limited utility): co-resident processes deliberately
  inducing repeated faulting loads / assists alongside cache-eviction loops.

## Mitigation

- Apply Intel **microcode/SGX SDK/PSW updates** per INTEL-SA-00334.
- **Compiler-assisted mitigation:** insert an **`LFENCE` after potentially
  vulnerable loads** to serialize and block transient forwarding; Intel/research
  toolchains provide an automated LVI pass (and replace `ret` with a
  non-speculative sequence) so developers do not hand-place every fence.
- Recompile SGX enclaves with the LVI mitigation enabled; understand the
  mitigation carries **substantial performance cost**, so apply it where the SGX
  threat model demands it.
- See the original LVI entry [./load-value-injection.md](load-value-injection.md)
  for additional background.

## References

- [Load Value Injection — Intel advisory guidance (CVE-2020-0551 / INTEL-SA-00334)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/load-value-injection.html)
- [INTEL-SA-00334 (Intel Security Center)](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00334.html)
- [Load Value Injection (Wikipedia)](https://en.wikipedia.org/wiki/Load_value_injection)
- [Intel SGX Load Value Injection advisory (Open Enclave)](https://github.com/openenclave/openenclave/security/advisories/GHSA-8934-g2pr-x6cg)
