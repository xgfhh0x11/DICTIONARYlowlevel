# Physical Memory Please: Memory-Aliasing Attacks on RISC-V PMP (PMPlease)

> PMPlease ports BadRAM-style physical memory-aliasing to RISC-V, showing that a rogue DRAM (DIMM) configuration can alias protected physical addresses and fully bypass PMP-based isolation that TEEs such as Keystone rely on.

## Mechanism

!!! note "Why the boundary breaks"
    RISC-V **Physical Memory Protection (PMP)** is the M-mode primitive that fences
    off firmware and enclave memory: a small set of PMP entries describe physical
    address *ranges* and the privilege levels allowed to read/write/execute them.
    Trusted-execution frameworks (e.g. **Keystone**) build enclave isolation and
    remote attestation on top of these PMP rules.

    PMP reasons about **logical physical addresses** — the addresses the CPU emits.
    It implicitly assumes a one-to-one map between an address and a DRAM cell. A
    **memory-aliasing** attack (the RISC-V analogue of x86 **BadRAM**) breaks that
    assumption: by tampering with a DIMM's SPD configuration so the module reports a
    larger capacity or remapped rank/bank/row geometry, two *different* physical
    addresses can be made to resolve to the *same* underlying DRAM cell. The attacker
    accesses the protected secret through an **alias address** that falls outside the
    PMP-guarded range, so the M-mode check passes while the data read/written is the
    protected one. The security boundary holds only as long as the physical address
    space PMP guards is faithfully one-to-one with memory — a property PMP cannot
    itself verify.

## Walkthrough

High-level, conceptual (from the uASC '26 paper and its public artifact):

1. **Profile DRAM addressing.** Determine how physical addresses map to rank/bank/row
   so the attacker knows which alias targets a guarded region.
2. **Plant a rogue DIMM configuration.** Reprogram the module's SPD so firmware sees a
   geometry in which an unguarded address aliases a PMP-protected address.
3. **Access via the alias.** Issue ordinary loads/stores to the alias address. PMP
   evaluates the alias (unprotected) range and allows it, but the operation lands on the
   protected cell — yielding read and/or write into the guarded region.
4. **End-to-end against a TEE.** Applied to Keystone, the aliasing primitive discloses
   full enclave memory and lets an attacker forge or undermine the remote-attestation
   chain, since the measured/sealed material is no longer confidential.

??? example "Conceptual shape only"
    The published artifact contains the rank/bank profiling and proof-of-concept
    aliasing scripts. This entry deliberately omits geometry constants and per-platform
    offsets; the takeaway for a defender is that PMP's guarantee is voided by any
    address-aliasing the platform permits below the CPU's physical-address abstraction.

!!! warning
    This is a *physical/firmware-trust* attack: it presumes the ability to reconfigure
    a DIMM (or otherwise induce aliasing). It does not require a PMP logic bug — the PMP
    rules are correct, but they protect an address space that is no longer one-to-one.

## Detection

- **Boot-time topology check.** Compare reported DRAM geometry (SPD capacity, rank/bank
  layout) against an expected, attested baseline; flag modules whose advertised capacity
  exceeds the physically present capacity (a hallmark of BadRAM-style spoofing).
- **Aliasing self-test.** Probe whether distinct physical addresses observably alias
  (write-here/read-there) during early firmware bring-up.
- On fielded systems, unexplained enclave-integrity or attestation failures, or PMP
  regions behaving as if writable from M-mode-untrusted contexts, are anomalies worth
  investigating.

## Mitigation

- **Firmware DIMM-validation at boot** (the paper's defense): the security monitor /
  firmware measures and validates DRAM configuration before enabling PMP-backed
  isolation, rejecting rogue or oversized geometries that enable software-driven aliasing.
- Bind remote attestation to the *validated* memory topology so a spoofed DIMM cannot
  silently pass attestation.
- Treat physical DRAM tampering in the threat model for any PMP-based TEE; combine with
  secure/measured boot and supply-chain controls on memory modules.
- **Known-bypass caveat:** the firmware check defeats *software*-induced aliasing but does
  not stop a sufficiently capable physical attacker (e.g. interposer hardware). PMP
  remains a logically sound primitive; the gap is the unverified address-to-cell mapping.

See also RISC-V isolation-bypass research via
[side channels](bypassing-isolated-execution-on-risc-v-using-side-channel.md) and
[fault injection](bypassing-isolated-execution-on-risc-v-with-fault-injection.md), and
the privilege-separated monitor design in
[Dorami](../hypervisor/dorami-privilege-separating-security-monitor-on-risc-v-tees.md).

## References

- [Physical Memory Please: Practical Memory-Aliasing Attacks on RISC-V PMP (uASC '26 PDF)](https://vanbulck.net/files/uasc26-pmplease.pdf)
- [uASC '26 proceedings entry](https://ojs.ub.rub.de/index.php/uASC/article/view/12712)
- [PMPlease artifact (GitHub)](https://github.com/dnet-tee/PMPlease)
- [Replication data (KU Leuven RDR)](https://rdr.kuleuven.be/dataset.xhtml?persistentId=doi:10.48804/8TYTBD)
