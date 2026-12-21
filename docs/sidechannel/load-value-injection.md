# Load Value Injection

> LVI (CVE-2020-0551) reverses the Meltdown data flow: instead of reading victim secrets out, an attacker injects attacker-controlled values *into* a victim's transient execution, enabling arbitrary hijacking of SGX enclaves.

## Mechanism
!!! note "Why it works"
    Modern CPUs transparently forward values between microarchitectural buffers (store buffers, fill buffers, load ports) to hide memory-access latency. When a victim load faults or triggers an assist, the processor may transiently source the load's value from one of these buffers rather than waiting for the fault to be handled. If an attacker has previously poisoned that buffer with a chosen value, that value is forwarded into the victim's register file during the transient window. Dependent gadget instructions then execute with the attacker's injected value before the processor detects the fault and squashes the transient state. Side-channel leakage (e.g., a cache timing signal) occurs before squash, allowing the attacker to observe secret-dependent traces that depend on their own injected input—effectively turning the victim into an oracle.

## Walkthrough

LVI unfolds in four conceptual phases, as documented by Van Bulck et al. (IEEE S&P 2020):

**Phase 1 — Buffer poisoning**

The attacker fills a targeted microarchitectural buffer (store buffer, fill buffer, or load port) with a chosen value `V`. For example, a store to an attacker-controlled address plants `V` in the store buffer.

```c
// Attacker side: plant a value into a shared fill buffer entry
volatile uint8_t dummy;
*attacker_page = INJECTED_VALUE;   // populates fill buffer
```

**Phase 2 — Fault or assist induction**

The attacker arranges for the victim to execute a load that will fault or require a microcode assist. In the SGX threat model this can be triggered by revoking a page-table entry's present bit, causing a page fault on the victim's next access.

```c
// Attacker manipulates page table to make victim load fault
// (requires kernel/hypervisor privileges or SGX AEX capability)
revoke_present_bit(victim_page);
resume_enclave();   // victim load now faults transiently
```

**Phase 3 — Transient gadget execution**

During the transient window following the fault, the CPU forwards `V` (from the poisoned buffer) as the load result. Instructions after the faulting load execute transiently using `V` as if it were the legitimate loaded value.

```c
// Conceptual victim gadget (inside SGX enclave):
secret = *faulting_ptr;           // transiently receives INJECTED_VALUE
leak_via_cache(array[secret * 64]); // secret-dependent cache access
```

**Phase 4 — Side-channel observation**

The attacker measures the cache state (e.g., using Flush+Reload on `array`) to determine which cache line was accessed, revealing which injected value caused the branch or computation of interest.

```
??? Expected Flush+Reload timing output (illustrative):
  array[0x00 * 64]: ~250 cycles  (cache miss)
  array[0x41 * 64]:  ~45 cycles  (cache hit -> INJECTED_VALUE == 0x41)
  array[0xff * 64]: ~250 cycles  (cache miss)
```

!!! warning "SGX-specific severity"
    Within an SGX enclave the attacker controls the untrusted OS and can trigger page faults at will without needing any vulnerability in the enclave code itself. Existing mitigations against Meltdown (KPTI) and Spectre (retpolines) do not prevent LVI. The paper reports performance overheads of 2x–19x for software-only defenses.

## Detection

- **Enclave attestation auditing**: Remote attestation can verify that a patched compiler toolchain (with `lfence`-hardened SGX SDK) produced the enclave binary, providing indirect evidence of mitigation.
- **Hardware performance counters**: Unusual rates of microcode assists or page-fault-induced AEX (Asynchronous Enclave Exit) events may indicate active exploitation attempts, though distinguishing LVI exploitation from normal enclave faults is difficult without purpose-built counters.
- **Binary analysis**: Static analysis of enclave binaries can check for the presence of `lfence` barriers after every load instruction; absence indicates an unpatched build.

## Mitigation

- **Compiler-inserted `lfence` after every load**: The primary software defense serializes execution after each load, preventing transient forwarding. Intel's mitigation guidance and the SGX SDK update automate this insertion.
- **Blacklist the `ret` instruction**: The `ret` instruction is particularly dangerous as a return-address injection gadget. Replace with an `lfence; ret` sequence or use a retpoline-like trampoline.
- **Microcode updates**: Intel released microcode updates that flush affected buffers on enclave entry/exit (VERW instruction use), reducing the attack surface though not eliminating it for all LVI variants.
- **Hardware fixes**: Future CPU generations include hardware mitigations that prevent illegal value forwarding from faulting loads.
- **Minimize enclave attack surface**: Reduce the number of code gadgets following memory loads inside SGX enclaves; prefer constant-time, branch-free computation.

## References

- [LVI: Hijacking Transient Execution through Microarchitectural Load Value Injection (lviattack.eu)](https://lviattack.eu)
- [Van Bulck et al., IEEE S&P 2020 — official paper page](https://lviattack.eu)
- [Intel Security Advisory INTEL-SA-00334 (CVE-2020-0551)](https://www.intel.com/content/www/us/en/security-center/advisory/intel-sa-00334.html)
- See also: [Meltdown](meltdown-kernel-memory-read.md), [Foreshadow-NG](foreshadow-ng.md), [Flush+Reload](flush-reload.md)
