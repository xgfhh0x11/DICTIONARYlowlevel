# waitid LPE / container escape (CVE-2017-5123)

> A 4.13 refactor of `waitid()` wrote the result `siginfo` to userland with `unsafe_put_user` but dropped the preceding `access_ok()` check, giving an unprivileged caller a constrained write to an arbitrary kernel address — usable for KASLR defeat and privilege escalation even under SMEP/SMAP and inside the Chrome sandbox.

## Mechanism

!!! note
    The user/kernel boundary for a usercopy is enforced by **`access_ok()`**, which
    confirms the destination pointer lies below the address-space limit. The
    `unsafe_put_user()` / `user_access_begin()` family is a *fast path*: it opens an
    `access_ok`-validated window (and on x86 toggles SMAP off via STAC) on the
    explicit contract that the **caller already validated the pointer**. In the 4.13
    `waitid()` rewrite that contract was broken — the syscall populated the user
    `infop` structure through the unsafe helpers without ever calling `access_ok()`.
    Because nothing re-checks the pointer, a caller-supplied **kernel** address is
    accepted and written to. The invariant crossed: "unsafe usercopy ⇒ pointer was
    pre-validated" no longer held.

The write is *constrained but exploitable*: the kernel copies a fixed-shape
`siginfo` (signal number, errno, code, pid, uid, status) into the target, so the
attacker does not get fully arbitrary contents, but does get a controlled-address
write of partially attacker-influenced 32-bit words.

## Walkthrough

High-level reproduction from the public Chris Salls write-up (conceptual only):

1. **Turn the write into a leak.** `unsafe_put_user` returns `-EFAULT` for an
   unmapped/invalid address but does **not** oops. Calling `waitid()` with probe
   addresses and observing success vs. `EFAULT` discloses which kernel pages are
   mapped — a KASLR oracle that needs no info-leak bug.
2. **Shape the contents.** The values written come from a `siginfo` produced by a
   child the attacker controls (via `fork()` and the child's exit/stop state), so
   fields such as the status/code words can be steered to produce useful non-zero
   writes a few bytes at a time.
3. **Target a kernel object.** With base known, aim the constrained write at a
   chosen kernel structure reachable from the current task (the public write-up
   pivots through task state to neutralise seccomp and then build a fuller R/W
   primitive).
4. **Escalate.** Once a stronger arbitrary read/write is bootstrapped, the standard
   finish applies: locate and overwrite the process credentials so the task runs as
   root (see [cred-struct-overwrite](cred-struct-overwrite.md) /
   [commit-creds](commit-creds.md)), then repair filesystem/namespace state to break
   out of a chroot/container sandbox.

!!! warning
    The bug matters disproportionately because `waitid` is on the **allowlist of
    common seccomp/sandbox policies** (including Chrome's). A constrained kernel
    write reachable from inside a sandbox converts a renderer-level compromise into a
    full host/container escape, which is why this CVE is a canonical "syscall on the
    allowlist" case study.

??? example "Why the unsafe helper is the dangerous part"
    `put_user()` performs its own `access_ok()`; `unsafe_put_user()` deliberately
    omits it for speed inside an already-opened `user_access_begin()/end()` region.
    Auditing for this bug class means flagging any `unsafe_*_user` use whose enclosing
    region lacks a dominating `access_ok()` on every pointer written.

## Detection

- **Static / source audit:** grep kernel and out-of-tree drivers for
  `unsafe_put_user` / `unsafe_get_user` / `user_access_begin` whose guarded pointers
  are not provably covered by an `access_ok()` (this is the exact pattern the fix
  added back). New `user_access_begin` callers are a high-value review target.
- **Runtime:** the leak primitive generates an unusually high rate of `waitid()`
  calls returning `-EFAULT` against scattered addresses — anomalous for a syscall
  normally used for child reaping. Per-process syscall-return telemetry (eBPF on a
  patched kernel, or auditd) flags the probing loop.
- **Post-exploitation:** the privilege step looks like every cred-overwrite LPE — a
  process whose `uid`/`euid`/capabilities flip to 0 without a legitimate `setuid`
  path. Detecting the credential transition (e.g. via integrity monitoring of
  `task->cred`) is more reliable than detecting the bug itself.

## Mitigation

- **Patch:** fixed upstream by re-adding the missing `access_ok()` checks to the
  `waitid()` userland writes (Kees Cook, merged into 4.13-stable). Any kernel at or
  beyond the patched stable releases is unaffected.
- **SMAP** does *not* save you here: the vulnerable path runs inside
  `user_access_begin()`, which intentionally clears SMAP, so the architectural
  defence is bypassed by construction — underscoring that SMAP protects against
  *accidental* user access, not against a missing software check.
- **Sandbox policy:** the incident motivates keeping seccomp allowlists minimal and
  treating any allowlisted syscall as kernel attack surface; defence-in-depth
  (separate kernel attack-surface reduction such as Landlock/seccomp-notify,
  unprivileged userns restrictions) limits blast radius of the next such bug.

## References

- [Exploiting CVE-2017-5123 with full protections (Chris Salls)](https://salls.github.io/Linux-Kernel-CVE-2017-5123/)
- [oss-security: CVE-2017-5123 waitid() not calling access_ok()](https://www.openwall.com/lists/oss-security/2017/10/12/18)
- [waitid(): Add missing access_ok() checks (lore.kernel.org)](https://lore.kernel.org/patchwork/patch/840488/)
- [Red Hat Bugzilla — CVE-2017-5123](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2017-5123)
- [Exploiting CVE-2017-5123 (reverse.put.as)](https://reverse.put.as/2017/11/07/exploiting-cve-2017-5123/)
