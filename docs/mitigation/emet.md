# EMET (Enhanced Mitigation Experience Toolkit)

> EMET was Microsoft's bolt-on toolkit that retrofitted exploit mitigations (DEP, ASLR, SEHOP, EAF, anti-ROP heuristics) onto legacy apps without recompilation; its features were folded into Windows Exploit Protection.

## Mechanism

!!! note "Bug class / invariant"
    EMET's premise: many older binaries were not built with modern mitigations, so an
    attacker exploiting them faced little resistance. EMET enforced the invariant that
    **mitigations can be applied to a process from the outside**, by injecting an agent DLL
    that hooks sensitive APIs and sets policies at runtime. It bundled forced
    [DEP](data-execution-prevention.md), mandatory/forced
    [ASLR](address-space-layout-randomization.md), SEHOP (structured-exception-handler
    overwrite protection), [Export Address Filtering](export-address-filtering.md), and
    **heuristic anti-ROP checks** (e.g. caller checks and stack-pivot detection at
    critical functions like `VirtualProtect`). The goal was to break common exploitation
    steps generically rather than fix specific bugs.

## Walkthrough

High-level, conceptual (from Microsoft's public documentation):

1. EMET configures per-application mitigation profiles and injects its agent into the
   protected process.
2. The agent hooks security-relevant APIs and enforces DEP/ASLR/SEHOP/EAF and anti-ROP heuristics.
3. An exploit attempts a known step — e.g. a stack pivot before calling `VirtualProtect`,
   or reading the export table to resolve APIs.
4. EMET's heuristic check detects the anomaly (bad caller, pivoted stack, EAF access) and
   terminates the process.
5. The exploit is interrupted even though the underlying vulnerability is unpatched.

!!! warning
    EMET is **end-of-life** (support ended 2018). Its heuristic, user-mode-hook approach was
    repeatedly bypassed in research, and Microsoft replaced it with built-in
    Exploit Protection. Use it only as historical context; deploy Exploit Protection instead.

## Detection

- EMET/Exploit Protection mitigation-trigger events in the Windows event log.
- On modern systems, prefer Windows Defender Exploit Protection telemetry for the same
  mitigation classes.

## Mitigation

- Migrate to built-in [Windows Exploit Protection](data-execution-prevention.md)
  (DEP/ASLR/CFG/ACG/CIG, etc.), which supersedes EMET.
- Recompile apps with modern mitigations where possible
  ([CFG](control-flow-guard.md), [CET](cet-hardware-enforced-stack-protection.md)).
- Do not rely on EMET on current Windows; it is unsupported.

## References

- [Moving Beyond EMET II – Windows Defender Exploit Guard (Microsoft MSRC)](https://msrc.microsoft.com/blog/2017/08/moving-beyond-emet-ii-windows-defender-exploit-guard/)
- [Life Beyond Microsoft EMET (SEI / Carnegie Mellon)](https://www.sei.cmu.edu/blog/life-beyond-microsoft-emet/)
