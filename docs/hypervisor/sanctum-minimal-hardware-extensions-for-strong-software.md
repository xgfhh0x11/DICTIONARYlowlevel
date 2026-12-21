# Sanctum: Minimal Hardware Extensions for Strong Software Isolation (RISC-V)

> An open RISC-V enclave design that provides SGX-style isolation while additionally closing the cache-timing and page-fault side channels — by partitioning DRAM with page coloring, giving each enclave its own page tables, and keeping the security-critical logic in a small, auditable software monitor.

## Mechanism

!!! note "The invariant Sanctum adds: isolate the access *pattern*, not just the data"
    Confidential-computing TEEs promise that a privileged adversary (a malicious
    OS/hypervisor) cannot read enclave memory. But on shared hardware the OS
    still controls page tables and can *observe* an enclave's memory-access
    **pattern** — through the **page-fault channel** (it manages the enclave's
    page tables, so it sees every faulting address) and through **cache timing**
    (enclave and adversary share caches/DRAM). SGX leaves these channels open.

    Sanctum's design principle is to **eliminate entire attack surfaces by
    isolation rather than plug leaks one by one**:

    - **DRAM region partitioning / page coloring.** Physical memory is split into
      regions that map to disjoint cache sets; an enclave is assigned its own
      regions, so its memory never shares last-level-cache sets with the
      adversary. This removes the *shared-cache* premise of cache side channels.
    - **Per-enclave page tables + isolated page-table walker.** Each enclave owns
      page tables held in its *own* protected DRAM, and the hardware walker is
      confined to that enclave's regions. The OS no longer manages enclave
      translations, which **closes the page-fault address channel**.
    - **Minimal trusted software (security monitor).** Most security logic lives
      in a small machine-mode monitor that does **not** perform cryptographic
      operations with secret keys, making it far easier to audit than opaque
      SGX microcode.

    This is a *defensive architecture* entry: there is no exploit, only the
    construction that removes a class of leakage.

## Walkthrough

Conceptual reconstruction from the USENIX Security 2016 paper and the IACR
ePrint 2015/564 technical report (Costan, Lebedev, Devadas).

1. **Threat model.** Adversary controls the OS/hypervisor and can run code on
   other cores; the goal is to protect an enclave's confidentiality *and* its
   access pattern.
2. **Memory layout.** Hardware exposes DRAM as colored regions. The monitor
   assigns disjoint regions to mutually distrusting enclaves and to the OS, so
   their working sets never alias in the cache.
3. **Translation isolation.** When an enclave runs, address translation uses the
   enclave's private page tables inside its own regions; the OS cannot edit them
   or learn faulting addresses, neutralizing the page-fault side channel.
4. **Monitor & attestation.** The machine-mode security monitor mediates enclave
   creation/entry/exit and provides **remote attestation** of the enclave's
   measurement, all in auditable software rather than microcode.
5. **Prototype.** Implemented on the open **Rocket RISC-V** core with modest
   hardware additions, allowing independent researchers to reason about the
   security properties.

??? example "What the minimal extensions buy (representative)"
    - Defense against the **page-fault channel** and **cache-timing channels**,
      not just memory disclosure — a gap left open by contemporary SGX.
    - A small, key-free trusted software base (the monitor) versus opaque,
      hard-to-analyze enclave microcode.

## Detection

Sanctum is a *prevention* design, so "detection" is best read as what it makes
observable or removes:

- **Side channels removed by construction.** Because enclave and adversary do
  not share cache sets and the OS cannot see enclave faults, the usual
  forensic/telemetry signals of a cache- or page-fault side-channel attack
  simply have nothing to measure on a correctly configured Sanctum system.
- **Monitor as a chokepoint.** Enclave lifecycle events (create, enter, exit,
  attest) pass through the security monitor, giving a single auditable place to
  log anomalous behavior and to anchor attestation evidence a remote verifier
  can check.
- **Open hardware aids analysis.** Because the Rocket-based prototype is open,
  defenders/auditors can inspect the isolation logic directly rather than trust
  closed microcode.

## Mitigation

Sanctum *is* the mitigation, and its ideas generalize:

- **Partition shared microarchitectural state.** Page coloring / DRAM region
  isolation is a reusable defense against cross-domain cache leakage relevant
  far beyond enclaves.
- **Remove OS control of enclave translations.** Per-enclave page tables close
  the page-fault channel — a design lesson later confidential-computing systems
  echo.
- **Keep the trusted monitor minimal and key-free.** A small, auditable monitor
  lowers the chance of bugs in the most privileged code — the same minimization
  argument as
  [dorami-privilege-separating-security-monitor-on-risc-v-tees.md](dorami-privilege-separating-security-monitor-on-risc-v-tees.md),
  [keystone-an-open-framework-for-architecting-tees.md](keystone-an-open-framework-for-architecting-tees.md),
  and the privilege-reduction philosophy of
  [rezone-disarming-trustzone-with-tee-privilege-reduction.md](rezone-disarming-trustzone-with-tee-privilege-reduction.md).
- **Note the residual.** Page coloring constrains memory layout and capacity;
  deployments must weigh that cost. It does not by itself address transient-
  execution or contention channels outside the modeled DRAM/cache partitioning.

## References

- [USENIX Security '16 — Sanctum (presentation page)](https://www.usenix.org/conference/usenixsecurity16/technical-sessions/presentation/costan)
- [IACR ePrint 2015/564 — Sanctum: Minimal Hardware Extensions for Strong Software Isolation (PDF)](https://eprint.iacr.org/2015/564.pdf)
- [dblp record — Costan, Lebedev, Devadas, USENIX Security 2016, pp. 857–874](https://dblp.org/rec/conf/uss/CostanLD16.html)
