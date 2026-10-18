# Data Execution Prevention (DEP)

> DEP/NX marks data pages (stack, heap) non-executable so the CPU faults if control flow ever tries to run injected shellcode from them — enforcing W^X.

## Mechanism

!!! note "Bug class / invariant"
    DEP enforces the **W^X** ("write XOR execute") invariant: a page may be writable or
    executable, but not both. The CPU's per-page **NX/XD bit** marks data regions
    (stack, heap, most non-code mappings) as non-executable. If a corrupted control-flow
    transfer redirects execution into such a region — the classic "inject shellcode onto
    the stack/heap and jump to it" attack — the processor raises a fault and the OS kills
    the process. DEP thus neutralizes *direct code injection*. Its existence is precisely
    what pushed attackers toward **code-reuse** techniques (ROP/JOP) that execute existing
    executable code instead of injected bytes.

## Walkthrough

High-level, conceptual (well-documented platform behavior):

1. The OS maps data pages (stack/heap) with NX set; only legitimate code sections are
   executable.
2. A memory-corruption bug lets the attacker write shellcode into a data buffer and hijack
   the instruction pointer to it.
3. The CPU attempts to execute from an NX page.
4. A no-execute fault is raised; the OS terminates the process — the injected shellcode
   never runs.
5. To bypass, attackers pivot to code-reuse: chain existing executable gadgets
   (return-oriented programming) or call
   `VirtualProtect`/`mprotect` via ROP to make a page executable
   (VirtualProtect/mprotect via ROP).

!!! warning
    DEP alone does **not** stop ROP/JOP or data-only attacks. It must be combined with
    forward/backward-edge CFI and ASLR to be effective.

## Detection

- No-execute / access-violation crashes on data pages — repeated DEP faults during
  untrusted-input handling indicate code-injection attempts.
- WER / Exploit Protection events; EDR crash telemetry on DEP-enabled processes.
- Suspicious runtime `VirtualProtect`/`mprotect` calls flipping pages to RX (a common
  DEP-bypass tell), especially from non-JIT processes.

## Mitigation

- Ensure DEP/NX is enabled system-wide and per-process (it is default on modern OSes; avoid
  opt-out for legacy apps).
- Combine with [ASLR](address-space-layout-randomization.md),
  [Control Flow Guard](control-flow-guard.md), and
  [CET shadow stacks](cet-hardware-enforced-stack-protection.md).
- Minimize RWX mappings; use [Arbitrary Code Guard](arbitrary-code-guard.md) to forbid
  creating/altering executable memory dynamically.

## References

- [Data Execution Prevention (Microsoft Learn)](https://learn.microsoft.com/en-us/windows/win32/memory/data-execution-prevention)
- [Exploit protection reference (Microsoft Learn)](https://learn.microsoft.com/en-us/defender-endpoint/exploit-protection-reference)
