# VoltPillager

> A ~$30 hardware fault-injection attack that injects messages on the CPU-to-VRM Serial Voltage Identification (SVID) bus to undervolt-glitch Intel SGX enclaves, defeating even fully patched software-undervolting countermeasures.

## Mechanism

!!! note "Bug class / invariant"
    Intel's SGX threat model assumes a malicious operator with software/OS
    control but treats the CPU package's internal voltage as trustworthy; the
    Plundervolt fix (CVE-2019-11157) removed *software* undervolting by locking
    the MSR. The invariant VoltPillager breaks is that voltage cannot be
    manipulated once software undervolting is disabled. In reality the CPU
    negotiates voltage with an external voltage regulator (VRM) over the **SVID**
    serial bus on the motherboard. With cheap microcontroller hardware
    physically attached to that bus, an attacker injects SVID packets to command
    out-of-spec voltages at precise moments — a hardware glitch the CPU's
    software locks cannot prevent. Faults injected during enclave computation
    enable fault-analysis key recovery.

## Walkthrough

High-level, from the USENIX Security 2021 paper (academic, defensive):

1. Build the low-cost SVID-injection device (a microcontroller wired to the
   board's CPU↔VRM SVID lines).
2. Trigger a target enclave computation (e.g. RSA/AES) and inject a precisely
   timed undervolt command on the SVID bus to fault a single operation.
3. Capture faulty outputs.
4. Apply fault analysis to recover keys; works on fully patched systems with
   software-undervolt countermeasures enabled, because the glitch is external.

??? example "Threat model note"
    VoltPillager requires *physical access* to the board — directly relevant to
    the "untrusted cloud operator with hardware access" assumption SGX is meant
    to defend against.

## Detection

- This is a physical/hardware attack; software/EDR cannot see SVID injection.
  Detection is physical-security and platform-integrity focused.
- Use chassis intrusion detection, tamper-evident seals, and supply-chain /
  data-center physical access controls.
- SGX remote attestation does not detect voltage glitching, so do not rely on it
  here.

## Mitigation

- Physical protection: restrict hardware access to SGX-bearing machines; the
  authors note no straightforward software fix exists.
- Architecturally, integrate voltage/glitch sensing or authenticated voltage
  control (later platforms move toward integrated voltage regulation, reducing
  external-bus exposure).
- Harden enclave crypto with fault-detection (redundant computation,
  verify-after-sign) so injected faults are caught before output is released.
- Re-evaluate the SGX adversary model for deployments where operators have
  physical access.

## References

- [VoltPillager (USENIX Security 2021)](https://www.usenix.org/conference/usenixsecurity21/presentation/chen-zitai)
- [VoltPillager project page](https://zt-chen.github.io/voltpillager/)
