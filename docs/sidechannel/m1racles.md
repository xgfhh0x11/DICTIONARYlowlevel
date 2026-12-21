# M1RACLES
> A two-bit, per-cluster system register on the Apple M1 that any two EL0 processes can read and write, forming a cross-process covert channel that bypasses OS isolation.

## Mechanism

!!! note "The invariant that is broken"
    An EL0 (unprivileged userspace) instruction stream should not have a shared, writable piece of architectural state that is visible across mutually-isolated processes without the OS mediating it. M1RACLES (CVE-2021-30747) breaks this because the Apple M1 implements an undocumented ARM system register — encoded as `s3_5_c15_c10_1` — that is **readable and writable from EL0** and holds two implemented bits (bit 0 and bit 1). Crucially the register is *per-cluster*: every core in a CPU cluster sees the same instance. Two processes scheduled on cores of the same cluster therefore share two bits of mutable state with no memory, file, socket, or syscall involved. This is a pure covert channel — it does not by itself read a victim's secrets — but it defeats the assumption that two sandboxed processes cannot communicate at all.

## Walkthrough

High-level, drawn from the public disclosure at m1racles.com:

1. **Shared state discovery.** The flaw is that an architectural register accessible at EL0 retains a value written by one core and is observable by another core in the same cluster.
2. **Clock-and-data protocol.** Two cooperating processes treat the two bits as a one-bit data line plus a one-bit clock. Conceptually, the sender writes a data bit (e.g. `1x`) and the receiver acknowledges by writing `00` to request the next bit, producing a synchronized bit stream.

    ??? example "Conceptual register access (fragment only)"
        ```asm
        ; read the per-cluster register from EL0 (conceptual)
        mrs   x0, s3_5_c15_c10_1
        ; write two bits back
        msr   s3_5_c15_c10_1, x0
        ```
        Only the *idea* of an `mrs`/`msr` pair on this encoding is shown; no working transport protocol is reproduced here.

3. **Throughput.** The author reports transfer rates over 1 MB/s (less when data redundancy/error-correction is added for robustness across scheduling jitter).
4. **Scope.** Works across different users and privilege levels because the channel lives below the OS abstraction layer. It is not a memory-disclosure primitive on its own.

!!! warning
    The realistic risk is narrow: covert channels matter only when malware is already running and wants to exfiltrate across a sandbox boundary (for example, a malicious app coordinating with a tracking library). It cannot infect a Mac or steal data unaided.

## Detection

- **Static/dynamic app analysis.** Direct use of system registers from userspace is anomalous. Apple's own App Store review pipeline already rejects apps that touch system registers directly; defenders can flag `mrs`/`msr` against undocumented encodings (notably `s3_5_c15_c10_1`) in submitted or installed binaries.
- **Binary scanning / EDR.** Hunt for the specific register encoding in disassembly and for tight loops alternating reads and writes of a single register — the signature of a clock-and-data transport.
- **Behavioral.** Two unrelated processes pinned to the same cluster exchanging data with no IPC, file, or network activity is the observable anomaly, though it is hard to catch at runtime.

## Mitigation

- **Not patchable in silicon.** The behavior is baked into the M1; a true fix requires a new chip revision.
- **Virtualization-based masking.** The register *can* be trapped/emulated by running the OS under a hypervisor that virtualizes EL0 access to it, but the disclosure notes this is impractical on macOS (would require reworking its VM/hypervisor design) and awkward on Linux because Apple deviates from the ARM spec around non-VHE hypervisor support.
- **Defense-in-depth.** Treat it as a covert channel only: keep untrusted code out of the system, rely on app-store/EDR scanning for direct system-register use, and accept that the channel is low-impact absent prior compromise.

## References

- [M1RACLES official disclosure (m1racles.com)](https://m1racles.com/)
- [Phoronix: M1RACLES covert channel](https://www.phoronix.com/news/Apple-M1-M1RACLES)
- [Tom's Hardware: Asahi Linux dev reveals M1RACLES](https://www.tomshardware.com/news/m1racles-covert-channel-vulnerability-apple-m1-chip)
