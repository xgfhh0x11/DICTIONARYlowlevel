# Control-flow Enforcement for indirect branch (CET IBT)

> Intel CET Indirect Branch Tracking requires every indirect-branch target to begin with an ENDBRANCH instruction, enforcing forward-edge control flow in hardware.

## Mechanism

!!! note "Bug class / invariant"
    Indirect Branch Tracking (IBT) is the **forward-edge** half of Intel CET (the
    backward-edge half being [shadow stacks](cet-hardware-enforced-stack-protection.md)).
    The invariant: **an indirect `CALL`/`JMP` may only land on an instruction explicitly
    marked as a legal target** — the `ENDBR32`/`ENDBR64` (`ENDBRANCH`) instruction. After
    an indirect branch the CPU enters a "wait-for-ENDBRANCH" state; if the next instruction
    is not `ENDBRANCH`, it raises a `#CP` (control-protection) fault. This denies the JOP/COP
    primitive of jumping into the *middle* of a function or into a gadget, because gadgets
    don't start with `ENDBRANCH`.

## Walkthrough

High-level, conceptual (from public CET documentation):

1. The toolchain emits `ENDBRANCH` at the start of every legitimate indirect-branch target;
   IBT is enabled for the process.
2. An attacker corrupts a function pointer (via a memory-corruption bug) to point at a
   gadget or mid-function offset.
3. The indirect branch executes; the CPU enters wait-for-ENDBRANCH.
4. The target's first instruction is not `ENDBRANCH` → `#CP` fault → the OS terminates the
   thread before the gadget runs.

!!! warning
    IBT is coarse: any `ENDBRANCH`-marked entry is permitted. Attackers may chain
    valid `ENDBRANCH` entry points (COP/JOP within allowed targets). Finer schemes such as
    **FineIBT** combine IBT with a type/hash check (see
    [FineIBT](fineibt.md)).

## Detection

- `#CP` control-protection faults on IBT-enabled processes — repeated faults during
  untrusted-input handling suggest attempted forward-edge hijacks.
- WER / OS crash telemetry referencing control-flow protection.
- EDR: early termination of CET-enabled processes correlated with exploit delivery.

## Mitigation

- Build with IBT/CET support and enable it on supporting CPUs/OSes.
- Pair with [CET shadow stacks](cet-hardware-enforced-stack-protection.md) (backward edge)
  and consider [FineIBT](fineibt.md) for type-aware enforcement.
- Avoid loading non-instrumented modules into IBT-protected processes.

## References

- [A Technical Look at Intel's Control-flow Enforcement Technology (Intel)](https://www.intel.com/content/www/us/en/developer/articles/technical/technical-look-control-flow-enforcement-technology.html)
- [Understanding Hardware-enforced Stack Protection (Microsoft)](https://techcommunity.microsoft.com/blog/windowsosplatform/understanding-hardware-enforced-stack-protection/1247815)
