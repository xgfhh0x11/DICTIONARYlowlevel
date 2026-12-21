# Win32k use-after-free 0-day (CVE-2025-24983)

> A race-conditioned use-after-free in win32k where a `W32PROCESS` structure is dereferenced one time too many, exploited in the wild since 2023 via the PipeMagic backdoor and patched March 2025.

## Mechanism

!!! note "Bug class: reference-count / lifetime UAF under a race"
    The security boundary broken here is **object lifetime**. In a specific win32k code
    path reached through the `WaitForInputIdle` API, the per-process `W32PROCESS`
    structure is dereferenced **one more time than it should be**. That extra dereference
    drops a reference (or operates on an object whose owning reference has already been
    released), leaving the kernel holding and later using a pointer to freed session-pool
    memory — a classic use-after-free.

    Because the over-dereference only manifests when two operations interleave, the bug is
    **race-conditioned**: an attacker must win a timing window to make the kernel free the
    object while another path still trusts the pointer. If the freed slot is then
    reclaimed with attacker-controlled data, the stale use becomes a controllable
    corruption that escalates a low-privileged user to SYSTEM.

## Walkthrough

High-level, from the public ESET / Microsoft disclosure (no exploit details published):

1. The attacker drives the vulnerable path using `WaitForInputIdle`, which reaches the
   win32k code that mishandles the `W32PROCESS` lifetime.
2. By racing concurrent threads, the attacker forces the extra dereference so the
   `W32PROCESS`-related object is freed while still referenced elsewhere.
3. The freed allocation is reclaimed (heap grooming) so the dangling reference now points
   at attacker-influenced contents.
4. The subsequent stale use is steered into a kernel read/write or control-flow primitive,
   then into token theft for SYSTEM.

!!! warning "Affected surface"
    Public reporting states the issue affects **pre-1809 Windows** — Windows 8.1, Server
    2012 R2, and the still-supported Server 2016 — and does **not** affect Windows 11 or
    current Windows 10. Despite SYSTEM-level impact, Microsoft rated it *Important* (not
    *Critical*) because exploitation requires winning a race.

## Detection

- The exploit was delivered by the **PipeMagic** modular backdoor; hunt for PipeMagic
  tradecraft: anomalous **named-pipe** creation used for C2/IPC, and a malicious dropper
  masquerading as a legitimate app (a fake ChatGPT/OpenAI client was used in 2024
  campaigns).
- Behavioural: a low-integrity / non-interactive process spawning UI message-loop activity
  and hammering `WaitForInputIdle`, paired with rapid thread creation (race driving), is
  anomalous.
- Post-exploitation: a normally low-privileged process suddenly running as SYSTEM, or a
  child process inheriting a SYSTEM token — correlate token/integrity changes with the
  parent's prior activity.
- EDR kernel telemetry: session-pool UAF crashes or unexpected `W32PROCESS`-related
  bugchecks on legacy hosts can indicate failed exploitation attempts.

## Mitigation

- **Patch**: apply the Microsoft March 2025 update (CVE-2025-24983). This is the primary
  and decisive fix.
- **Upgrade**: move legacy hosts off Windows 8.1 / Server 2012 R2 (out of support) and to
  builds 1809+ / Windows 11, which are unaffected.
- Reduce win32k exposure for processes that do not need GDI/USER via the Win32k system-call
  filtering process-mitigation policy.
- Defence-in-depth on session pool: HVCI/VBS and pool integrity features raise the cost of
  reclaiming the freed object reliably.

## References

- [Microsoft Security Update Guide — CVE-2025-24983](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-24983)
- [2-year-old Windows kernel 0-day exploited in the wild — Cyber Security News](https://cybersecuritynews.com/microsoft-2-year-old-windows-kernel-0-day/)
- [ESET Research disclosure thread](https://infosec.exchange/@ESETresearch/114148213672762050)

## See also

- [eprocess-token-stealing.md](eprocess-token-stealing.md)
- [access-token-theft-via-arbitrary-kernel-r-w.md](access-token-theft-via-arbitrary-kernel-r-w.md)
