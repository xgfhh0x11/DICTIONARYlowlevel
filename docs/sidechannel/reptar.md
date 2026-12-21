# Reptar (CVE-2023-23583)

> A redundant `REX` prefix on `REP MOVSB` triggers an inconsistent micro-op replay on FSRM-capable Intel cores, causing hangs and — in limited cases — a CPL3-to-CPL0 privilege escalation.

## Mechanism

!!! note "Why the boundary breaks"
    Modern Intel cores implement *Fast Short Repeat Move* (FSRM), a microcode/
    hardware optimization that accelerates short `REP MOVSB` string copies. Reptar
    is a decoder/sequencer corner case: when `REP MOVSB` is encoded with a
    **redundant `REX` prefix** (an x86 prefix byte that, in this position, carries
    no architectural meaning and should simply be ignored), the front-end and the
    FSRM fast path disagree about instruction length and micro-op state.

    The invariant that breaks is **architectural-state consistency under
    speculation/rollback**. The redundant prefix puts the machine into a state the
    designers did not anticipate, so:

    - branch mispredict recovery and the micro-op sequencer can leave the pipeline
      in an inconsistent state,
    - register and instruction-pointer state can become corrupted or "stuck,"
    - in the worst observed cases the inconsistency lets unprivileged (ring 3) code
      influence privileged (ring 0) execution, i.e. an **escalation of privilege**.

    The primary impact is a deterministic machine **hang/crash** (a denial of
    service reachable from any unprivileged context, including a guest), making
    Reptar a *correctness* bug with side-channel-adjacent and EoP consequences
    rather than a pure data-leak channel.

## Walkthrough

The public Google writeup describes constructing the faulting instruction and
observing the machine wedge. Conceptually:

```asm
; Conceptual: an architecturally-redundant REX prefix in front of a
; fast-short REP MOVSB string move. The exact triggering context is
; microarchitectural and is NOT a copy-paste exploit.
    rep movsb            ; fast short repeat move (FSRM path)
; ...preceded by a redundant REX prefix byte under specific conditions
```

High-level reproduction logic from the advisory and disclosure:

1. Run the redundant-prefix `REP MOVSB` form inside a tight loop / specific
   speculative window on an FSRM-capable core.
2. Observe **non-deterministic corruption**: instruction pointer or register
   state diverges from the architectural definition.
3. On a single thread the core hangs; with sibling logical cores active, the
   whole physical core (and often the machine) locks up.

??? example "Observed effect (conceptual)"
    ```text
    [thread 0] issues redundant-prefix REP MOVSB ...
    [core]     micro-op state inconsistent -> machine check / hard hang
    => unprivileged code halts the physical core (DoS); rare EoP CPL3->CPL0
    ```

!!! warning
    Because the trigger needs no special privilege, a malicious **VM guest or
    container tenant** can hang a shared host. This is the cloud-relevant threat
    model: availability loss across a multi-tenant boundary.

## Detection

- **Unexpected core/machine hangs or machine-check events** correlating with
  untrusted workloads are the primary signal; look for `MCE`/`#MC` entries in
  IPMI/BMC logs, `mcelog`, and kernel ring-buffer hard-lockup warnings.
- Host watchdog / NMI-watchdog hard-lockup detections on cores that recently ran
  guest or sandboxed code.
- Telemetry for processes emitting **unusual instruction streams with redundant
  prefixes** (perf/ETW instruction sampling, anti-cheat-style code scanners);
  legitimate compilers do not emit a redundant `REX` before `REP MOVSB`.
- Crash-loop / liveness alerts on hypervisor hosts triggered by a single tenant.

## Mitigation

- Apply Intel's **microcode update** for INTEL-SA-00950 / CVE-2023-23583. Intel
  shipped microcode that corrects the redundant-prefix handling; distros ship it
  via `microcode_ctl` / `intel-ucode` and OEM BIOS updates.
- Until patched, **disabling SMT/hyper-threading** reduces (but does not
  eliminate) the blast radius of the hang on some configurations.
- Keep hypervisor and OS up to date so the corrected microcode is loaded early at
  boot (early-microcode loading).

## References

- [Intel — Redundant Prefix Issue (CVE-2023-23583)](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/advisory-guidance/redundant-prefix-issue.html)
- [Qubes OS QSB-097: "Reptar" Intel redundant prefix vulnerability](https://www.qubes-os.org/news/2023/11/15/qsb-097/)
- [oss-security — CVE-2023-23583 disclosure (Reptar)](https://www.openwall.com/lists/oss-security/2023/11/14/4)
