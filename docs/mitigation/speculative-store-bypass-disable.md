# Speculative Store Bypass Disable

> SSBD sets a CPU control bit (IA32_SPEC_CTRL[SSBD]) that stops loads from speculatively bypassing older, unresolved stores to overlapping addresses — the mitigation for Spectre Variant 4 (CVE-2018-3639).

## Mechanism

!!! note
    Conceptual: WHY it works, the invariant/theory.

Out-of-order CPUs use a *memory disambiguation predictor*: when a load is
ready but an older store's address is not yet computed, the predictor may
guess that the store and load do **not** alias and let the load execute
speculatively against the value already in memory/cache. If the prediction
is wrong (they *do* overlap), the load read a *stale* value — the value
that existed before the older store committed. The pipeline later detects
the conflict and re-executes the load architecturally, so the program's
final result is correct.

Spectre Variant 4 ("Speculative Store Bypass", CVE-2018-3639) abuses the
**transient** window before that correction: during it, a sandboxed
attacker can have a load read a stale value and then forward it into a
dependent operation whose microarchitectural footprint (cache state) the
attacker can measure. In a language sandbox (e.g. a JIT'd JavaScript
engine) this can let attacker-controlled code read memory it should not.

The mitigation, **Speculative Store Bypass Disable (SSBD)**, removes the
prediction entirely: setting the SSBD bit in the `IA32_SPEC_CTRL` MSR
tells the core to **not speculate loads past unresolved stores** — the
load waits until prior store addresses are known. The invariant restored
is *no load value may depend on a store-bypass misprediction*. That
safety has a cost: it serializes load/store ordering more strictly and
carries a notable performance impact, which is why SSBD is not enabled
unconditionally for every process by default.

Linux exposes SSBD with several policies because most code does not host
untrusted sandboxed code and does not need it:

- **off** — never disable speculative store bypass (leave the CPU fast,
  vulnerable).
- **on** — unconditionally disable speculative store bypass system-wide.
- **auto** — kernel picks the appropriate behavior for the CPU.
- **prctl** — per-thread opt-in: a process asks for SSBD via `prctl()`.
- **seccomp** — like `prctl`, but every seccomp-sandboxed thread gets
  SSBD by default unless it explicitly opts out.

On x86 this requires updated microcode (Intel); AMD implementations
likewise expose the control. POWER and arm64 have analogous mitigations.

## Walkthrough

Check the current vulnerability/mitigation status via sysfs:

```bash
cat /sys/devices/system/cpu/vulnerabilities/spec_store_bypass
```

Typical outputs:

```
Mitigation: Speculative Store Bypass disabled via prctl and seccomp
```

or, when no mitigation is active:

```
Vulnerable
```

(Absence of the file means the running kernel predates the mitigation.)

Inspect the boot-time policy:

```bash
grep -o 'spec_store_bypass_disable=[a-z]*' /proc/cmdline
```

To opt a single program into SSBD at runtime, use `prctl()` with
`PR_SET_SPECULATION_CTRL` / `PR_SPEC_STORE_BYPASS`:

```c
#include <sys/prctl.h>
#include <stdio.h>

int main(void) {
    /* Query current state */
    int s = prctl(PR_GET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS, 0, 0, 0);
    printf("PR_SPEC_STORE_BYPASS state = %d\n", s);

    /* Disable speculative store bypass for this thread (and children) */
    if (prctl(PR_SET_SPECULATION_CTRL, PR_SPEC_STORE_BYPASS,
              PR_SPEC_DISABLE, 0, 0) != 0)
        perror("prctl PR_SPEC_DISABLE");

    /* PR_SPEC_FORCE_DISABLE makes it permanent for all descendants */
    return 0;
}
```

Compile and run on an authorized host:

```bash
cc -o ssbd_demo ssbd_demo.c && ./ssbd_demo
```

Expected (example) output, where the returned flags encode the prctl
state (e.g. enabled vs disabled bits):

```
PR_SPEC_STORE_BYPASS state = 2
```

## Detection

- The sysfs file `/sys/devices/system/cpu/vulnerabilities/spec_store_bypass`
  is the authoritative status: `Vulnerable`, `Not affected`, or a
  `Mitigation: ...` string.
- Whether a *specific* process has SSBD on is visible only through its own
  `PR_GET_SPECULATION_CTRL` query, not globally.

## Mitigation

- Boot with `spec_store_bypass_disable=seccomp` (common default policy):
  sandboxed (seccomp) workloads get SSBD automatically; everything else
  stays fast.
- For untrusted JITs, opt in explicitly via `prctl(PR_SET_SPECULATION_CTRL,
  PR_SPEC_STORE_BYPASS, PR_SPEC_DISABLE)`.
- Keep microcode updated; on Intel the SSBD MSR bit requires it.
- Related speculation defenses: see
  [indirect-branch-restricted-speculation](indirect-branch-restricted-speculation.md)
  and [retpoline](retpoline.md).

## References

- [Linux kernel: Speculative Store Bypass (hw-vuln) — Ubuntu Variant 4 KB](https://wiki.ubuntu.com/SecurityTeam/KnowledgeBase/Variant4)
- ssbd-tools README (tyhicks) — prctl SSBD usage
- [Phoronix: An Initial Look At Spectre V4 Speculative Store Bypass With AMD On Linux](https://www.phoronix.com/review/spectre4-amd-initial)
