# Crash-Resistant Oriented Programming

> Use legitimate exception handling (SEH/VEH + VirtualQuery) as a crash-resistance primitive to probe memory and chain real functions fault-tolerantly, defeating ASLR, fine-grained/JIT re-randomization, and information-hiding defenses.

## Mechanism

!!! note
    Normally a wild memory read crashes the process, so an attacker gets one attempt.
    CROP (Gawlik et al., NDSS 2016) builds a **crash-resistance primitive** from the
    target's own exception machinery: Windows Structured/Vectored Exception Handling
    (`try/except`, VEH) plus `VirtualQuery()` let code probe arbitrary addresses and catch
    the resulting access violations, *resuming* instead of dying. This yields a **memory
    oracle** — a read primitive that survives faults — to scan the entire address space.
    Combined with **function chaining** (invoking real, already-present functions in a
    fault-tolerant loop), it derandomizes layout and reads hidden data without any
    control-flow hijack, breaking ASLR, fine-grained code re-randomization, JIT-ROP
    defenses, and information-hiding schemes (CPI, Readactor) that assume crashes stop a
    scan.

## Walkthrough

Conceptual probe loop:

```c
DWORD probeMemory(void *addr) {
  __try {
    volatile char c = *(char*)addr;   // may fault
    return PROBE_READABLE;
  } __except (EXCEPTION_EXECUTE_HANDLER) {
    return PROBE_FAULT;               // caught -> keep scanning
  }
}
// or query permissions without faulting:
MEMORY_BASIC_INFORMATION mbi;
VirtualQuery(addr, &mbi, sizeof(mbi));
```

Attack outline (from the paper):

1. Bootstrap from a memory-disclosure/scripting foothold (e.g. a browser) with the
   ability to call into native code or trigger reads.
2. Scan with the crash-resistant oracle to locate module bases / the TEB; the paper
   reports throughput such as ~18,357 probes/s (64-bit Firefox/Linux) and ~718/s
   (Firefox/Windows).
3. Resolve APIs with `GetProcAddress()` (needs only a module base) and chain real
   functions; the paper uses entries like `LdrInitShimEngineDynamic` precisely because
   defenses such as EMET/CCFIR did not blacklist them.
4. Use the recovered layout to defeat the diversification/info-hiding defense and stage
   the real payload.

!!! warning
    CROP is a *derandomization / read* technique, not by itself code execution; its value
    is making subsequent ROP/JOP reliable against defenses that rely on attackers crashing.

## Detection

- Abnormally high access-violation/exception rates handled in-process; telemetry on SEH/VEH
  install and on `VirtualQuery` sweeps over the address space.

## Mitigation

- Limiting/monitoring exception-driven probing, execute-only memory with destructive
  reads, and CFI that constrains the function-chaining step; the paper motivates
  defenses that make faults non-resumable for attacker code.

## References

- [Enabling Client-Side Crash-Resistance to Overcome Diversification and Information Hiding — Gawlik et al., NDSS 2016](https://www.ndss-symposium.org/wp-content/uploads/2017/09/enabling-client-side-crash-resistance-overcome-diversification-information-hiding.pdf)
