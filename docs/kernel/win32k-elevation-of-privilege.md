# Win32k Elevation of Privilege (CVE-2023-29336)

> A win32k privilege-escalation bug rooted in inconsistent reference counting of a nested menu object; discovered by Avast after in-the-wild exploitation and patched in Microsoft's May 2023 update.

## Mechanism

!!! note
    win32k locks (reference-counts) UI objects it is actively using so they are not destroyed underneath an in-progress operation. The invariant: *every object the kernel will still touch after a user-mode transition must be locked for the duration*.

    CVE-2023-29336 breaks this for a **nested menu object**. When a menu operation runs, win32k locks the containing window object but **fails to lock the menu object nested within it**. During menu enable/redraw processing (`xxxEnableMenuItem` → menu traversal via `MNGetPopupFromMenu` / `xxxMNUpdateShownMenu`), the code transitions to user mode (e.g. through `xxxRedrawTitle`), and the menu's reference can be released prematurely.

    On return, kernel code dereferences the now-freed menu object — a **use-after-free**. Because the freed slot can be reclaimed by attacker-controlled data, the dangling reference becomes a controlled read/write primitive rather than a crash.

This is the same *family* of win32k weaknesses as the reference-counting class documented in [Smash the Ref](smash-the-ref-win32k-reference-count-bug-class.md): the kernel re-enters user mode while holding an under-protected object, and an unprivileged thread arranges for the object to be freed and replaced.

## Walkthrough

Conceptual reproduction based on the Numen Cyber Labs analysis. Logical steps only — no offsets or struct layouts.

!!! warning
    Educational, defense-oriented outline of a *patched* bug. Deliberately omits exploit-grade detail.

**Step 1 — Build a crafted menu hierarchy.**
The attacker constructs a multi-level menu where a submenu carries a specific system command identifier (a close/`SC_CLOSE`-style ID). Selecting it drives the vulnerable enable/redraw traversal path.

**Step 2 — Trigger the under-locked path.**
Invoking the menu-enable operation makes win32k walk into the nested menu. The window is locked; the menu is not.

**Step 3 — Free during the user-mode transition.**
While the kernel is parked returning through `xxxRedrawTitle`, the attacker causes the nested menu's reference to drop, freeing the object before the kernel is finished with it.

**Step 4 — Reclaim the freed slot.**
The freed menu memory is re-occupied with attacker-controlled window-class extra-bytes data, so the dangling pointer now references shaped data. See [heap grooming / feng shui](../primitive/heap-grooming-feng-shui.md).

**Step 5 — Read/write to token theft.**
Using `GetMenuBarInfo` (read) and `SetClassLongPtr` (write) against the reclaimed object, the attacker assembles kernel read/write, locates the `SYSTEM` token, and swaps it into the current process for `SYSTEM` privileges. See [EPROCESS token stealing](eprocess-token-stealing.md) and [use-after-free](../primitive/use-after-free.md).

## Detection

- **Menu-object lifecycle anomalies.** Telemetry or crash analysis showing a menu object freed and immediately re-referenced during `xxxEnableMenuItem` / `xxxRedrawTitle` processing.
- **`win32kfull` bugchecks** referencing menu traversal routines, especially on Windows 10 / Server 2008–2016 hosts, are a fingerprint of failed exploitation attempts.
- **Post-exploitation token swap.** A non-elevated GUI process suddenly running with the `SYSTEM` token; EDR token-context monitoring catches the data-only privilege change.
- **Suspicious window-class extra-bytes shaping** (large `cbWndExtra`, forged menu-bar structures consumed by `GetMenuBarInfo`) emerging from an untrusted process.

## Mitigation

- **Apply the May 2023 Patch Tuesday update** addressing CVE-2023-29336; the fix adds the missing lock on the nested menu object so it cannot be freed during the callback window.
- **Upgrade off affected platforms.** The bug does not affect Windows 11; the affected set is older Windows 10, Windows 8, and Windows Server 2008/2012/2016.
- **Win32k syscall filtering** for processes that do not require GUI calls removes the reachability of menu paths entirely. See [Disable Win32k system calls](../mitigation/disable-win32k-system-calls.md).
- **Type isolation** in modern win32k separates object classes to blunt reclaim-the-freed-slot strategies. See [Win32k type isolation](win32k-type-isolation-mitigation.md).
- **Defense in depth.** Credential/token-theft monitoring limits the value of the final data-only stage.

## References

- [Analysis of CVE-2023-29336 Win32k Privilege Escalation Vulnerability (with POC) — Numen Cyber Labs](https://www.numencyber.com/cve-2023-29336-win32k-analysis/)
- [PoC released for Windows Win32k bug exploited in attacks — BleepingComputer](https://www.bleepingcomputer.com/news/security/poc-released-for-windows-win32k-bug-exploited-in-attacks/)
- [Microsoft fixes two actively exploited bugs (CVE-2023-29336, CVE-2023-24932) — Help Net Security](https://www.helpnetsecurity.com/2023/05/09/cve-2023-29336-cve-2023-24932/)
