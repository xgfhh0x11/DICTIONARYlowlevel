# eXtended Flow Guard (XFG)

> XFG is a type-aware evolution of Control Flow Guard: indirect calls must match a ~55-bit hash of the target function's prototype, not just be any valid function entry.

## Mechanism

!!! note "Bug class / invariant"
    Coarse-grained [CFG](control-flow-guard.md) allows an indirect call to reach *any*
    valid function entry, so attackers pivot between legitimate-but-wrong targets. XFG
    tightens the forward-edge invariant to: **an indirect call may only reach a function
    whose prototype matches the call site.** The MSVC toolchain computes a **type-based
    hash** (~55 bits, derived from the function's return type and argument types) and
    embeds it just before each XFG-eligible function. At an instrumented indirect call,
    the generated code loads the expected hash and compares it against the hash stored with
    the resolved target; a mismatch triggers a fast-fail. This dramatically shrinks the set
    of callable targets for a corrupted pointer, since the attacker must find a valid entry
    with a *matching prototype hash*.

## Walkthrough

High-level, conceptual (from public analysis, e.g. Connor McGarr's writeup):

1. Code is compiled with XFG; each protected function is prefixed with its prototype hash,
   and call sites carry the expected hash.
2. An attacker corrupts an indirect-call pointer (e.g. via a UAF controlling a vtable).
3. Execution reaches the XFG-checked indirect call; the call-site hash is compared with the
   target's stored hash.
4. The attacker's chosen target has a different prototype hash → mismatch → fast-fail
   termination.
5. To succeed, the attacker is restricted to targets matching the exact prototype hash,
   greatly limiting useful gadgets/pivots.

!!! warning
    XFG is still a static, type-based check. Research (e.g. abusing functions that share a
    hash, or backward-edge/data-only attacks) shows it is not absolute; pair it with
    backward-edge protection ([CET shadow stacks](cet-hardware-enforced-stack-protection.md)).

## Detection

- Fast-fail crash telemetry on XFG-enabled processes (control-flow guard check failures)
  during untrusted-input handling indicates forward-edge hijack attempts.
- WER / Exploit Protection events; EDR early-termination correlation with exploit delivery.

## Mitigation

- Build with XFG where the toolchain/OS support it; combine with
  [CFG](control-flow-guard.md) for compatibility and
  [CET shadow stacks](cet-hardware-enforced-stack-protection.md)/
  [CET IBT](control-flow-enforcement-for-indirect-branch.md) for full-edge coverage.
- Avoid loading non-instrumented modules into XFG-protected processes.
- Keep [DEP](data-execution-prevention.md)/[ASLR](address-space-layout-randomization.md) enabled underneath.

## References

- [Exploit Development: Examining XFG (Connor McGarr)](https://connormcgarr.github.io/examining-xfg/)
- [How the MSVC Compiler Generates XFG Function Prototype Hashes (Quarkslab)](https://blog.quarkslab.com/how-the-msvc-compiler-generates-xfg-function-prototype-hashes.html)
