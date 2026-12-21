# SmashEx (CVE-2021-0186)

> An untrusted OS interrupts an SGX enclave at an unsafe moment and re-enters it through the exception path, corrupting enclave state to disclose secrets or hijack control flow.

## Mechanism

!!! note "Bug class: non-atomic re-entry across the asynchronous/synchronous exception boundary"
    An SGX enclave shares its address space with an untrusted OS that controls *when* the enclave is interrupted. On an asynchronous interrupt the hardware performs an Asynchronous Enclave Exit (AEX); the OS later resumes the enclave with `ERESUME`. Enclave runtimes also offer a *synchronous* in-enclave exception handler so the enclave can react to faults.

    The invariant SmashEx breaks is **atomicity of the enclave's own critical sections**. A normal OS or application can mask interrupts while a handler sets up its stack/context. An enclave cannot, because the entity that would honor such a request (the OS) is the adversary. The hardware provides no primitive to make the prologue of a handler — or the window right after `EENTER`, before the trusted stack pointer is established — uninterruptible. An attacker can therefore deliver an exception while the enclave is *already inside* its exception machinery, re-entering a routine that was never written to be re-entrant. The second entry runs with partially-initialized or attacker-influenced state (notably an `RSP` that may still point into host memory), turning a confidentiality boundary violation into an integrity/control-flow violation.

## Walkthrough

??? example "High-level conceptual reproduction (CCS 2021, Cui et al.)"
    The public paper outlines the attack as a race the malicious host wins by precise interrupt timing:

    1. The host calls `EENTER` to invoke an ecall. There is a brief window before the runtime finishes installing the trusted stack pointer.
    2. The host raises an exception (e.g. an asynchronous interrupt) inside that window, forcing an AEX.
    3. The host drives the runtime's exception-handling entry (e.g. a host-supplied command such as the second-chance exception path) while supplying a host-controlled `RSP`.
    4. On `ERESUME`, the enclave's handler runs with a stack pointer that resides in *host* memory, or re-enters a routine mid-update of its own saved context.
    5. The corrupted context enables disclosure of enclave memory or a return-oriented control-flow hijack.

    Public PoCs demonstrated leaking an RSA private key and dumping enclave memory. No precise gadget chain or offsets are reproduced here.

## Detection

!!! warning "Signals are subtle — the OS is the attacker, so host logs are not authoritative"
    - **Abnormally high AEX / interrupt rate targeting a single enclave thread.** SmashEx requires precise, repeated interruption; an enclave taking far more asynchronous exits than its workload justifies is anomalous (observable via SGX SDK exit counters or perf interrupt counts on the hosting thread).
    - **Repeated faulting `ERESUME` / `EENTER` cycles** on one TCS, or repeated invocation of the second-chance exception path.
    - **Crashes or `#GP`/`#PF` inside enclave handler prologues** correlated with externally-induced interrupts.
    - For attestation-based deployments, an enclave linked against a pre-patch SDK version is itself the detectable risk indicator.

## Mitigation

!!! note "Patch the runtime; prefer atomicity where the platform allows"
    - **Update the SGX runtime.** Intel SGX SDK for Linux **2.14+** (Windows **2.13+**) adds validation of the untrusted `RSP` and hardens exception-context construction. Microsoft Open Enclave fixed it as **CVE-2021-33767** (v0.17.1). Teaclave (Apache) fixed it in **v0.3.0**. Google Asylo, EdgelessRT, Rust SGX SDK, SGX-LKL and others were also affected and patched.
    - **Validate untrusted register state on every entry/re-entry** — never trust a host-supplied stack pointer; switch to a known-good trusted stack before doing anything stateful.
    - **Make handler setup re-entrancy-safe** so an interrupt during the prologue cannot resume into a half-initialized critical section.
    - The paper notes hardware atomicity primitives for enclaves would be the cleaner long-term fix; software patches trade some functionality for safety.

## References

- [SmashEx project page (Cui, Yu, Shinde, Saxena, Cai — CCS 2021)](https://jasonyu1996.github.io/SmashEx/)
- [Apache Teaclave: Security Advisory of SmashEx and CVE-2021-0186](https://teaclave.apache.org/blog/2021/11/01/security-advisory-of-smashex-and-cve-2021-0186/)
