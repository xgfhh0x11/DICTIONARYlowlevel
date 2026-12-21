# Win32k ConsoleControl Offset Confusion (CVE-2022-21882)

> A win32kfull type/offset confusion in the `tagWND` extra-bytes field, reachable through the `xxxClientAllocWindowClassExtraBytes` user-mode callback; it is a patch bypass of CVE-2021-1732 and was exploited in the wild for local privilege escalation.

## Mechanism

!!! note
    win32k stores per-window "extra bytes" (`cbWndExtra` / window-class extra bytes) whose *interpretation* depends on a flag bit in the window object. For an ordinary window the extra-bytes field (`tagWND.WndExtra` / `pExtraBytes`) is treated as a **user-mode pointer**. For a window marked as a console window (the `0x800` flag set via `NtUserConsoleControl`), the **same field is reinterpreted as a kernel desktop-heap offset**.

    The invariant the kernel must hold is: *the window's type/flag state at the start of the extra-bytes allocation callback is still valid when the kernel consumes the returned value*. The bug breaks this invariant. While the kernel is parked in the `xxxClientAllocWindowClassExtraBytes` user-mode callback (used to allocate window extra bytes), the attacker re-enters the kernel via `NtUserConsoleControl` and flips the window into a "console window," changing how the field is interpreted.

    When the callback returns, the kernel does **not** re-validate the window type. A value the attacker controls as a *pointer* is now consumed as a *kernel-heap offset* (or vice-versa) — a classic offset/pointer **type confusion** that yields an out-of-bounds write into the desktop heap.

This is a *patch bypass*: CVE-2021-1732 was the same class of confusion, but Microsoft's fix only covered the `xxxCreateWindowEx` path. CVE-2022-21882 reaches `xxxClientAllocWindowClassExtraBytes` through additional system window procedures (`xxxSwitchWndProc`, `xxxSBWndProc`, `xxxMenuWindowProc`, `xxxDesktopWndProc`), which the original patch never guarded.

## Walkthrough

Conceptual reproduction, based on the Project Zero in-the-wild RCA and the Unit 42 two-part analysis. Logical steps only.

!!! warning
    The following is a high-level outline of *publicly disclosed and patched* behavior for detection and education. It is intentionally non-actionable: no offsets, gadgets, or copy-paste code.

**Step 1 — Hook the user-mode callback.**
The attacker installs a hook in the process `KernelCallbackTable` for the entry corresponding to `xxxClientAllocWindowClassExtraBytes`. This gives them a kernel-initiated callback they control.

**Step 2 — Flip the window type mid-callback.**
From inside the hooked callback, call `NtUserConsoleControl` to set the console-window flag (`0x800`) on the target `tagWND`. The window's extra-bytes field is now *semantically* a kernel offset, even though the kernel began the operation expecting a user pointer.

**Step 3 — Confused write.**
The callback returns. The kernel resumes without re-checking the flag and consumes the attacker-influenced field under the wrong interpretation, producing a controlled out-of-bounds write within the desktop heap.

**Step 4 — Build read/write primitives.**
The OOB write is used to enlarge an adjacent window's `cbWndExtra`, turning a normally-bounded `SetWindowLongPtr` write into a wider primitive. A forged menu structure plus `GetMenuBarInfo` provides a controlled read. See [tagWND cbWndExtra arbitrary-write primitive](tagwnd-cbwndextra-cbwndextra-arbitrary-write-primitive.md).

**Step 5 — Token theft.**
With kernel read/write, the attacker walks the `EPROCESS` list, copies the `SYSTEM` process token into the attacking process, and runs as `SYSTEM` — a data-only attack that never executes injected kernel code. See [EPROCESS token stealing](eprocess-token-stealing.md).

## Detection

- **`KernelCallbackTable` integrity.** Hooks on the win32k client callback table from a non-system, GUI process are a strong signal. EDR that snapshots `KernelCallbackTable` and compares against the loaded image baseline can flag the tamper.
- **Anomalous `NtUserConsoleControl` use.** Legitimate callers of console-control paths are narrow. A `NtUserConsoleControl` invocation issued from *within* a window-class extra-bytes allocation callback is highly abnormal sequencing.
- **Win32k anomaly telemetry.** Watch for `SetWindowLongPtr`/`SetWindowLong` writes that imply an oversized `cbWndExtra`, and forged `spmenu`/menu-bar structures consumed by `GetMenuBarInfo`.
- **Behavioral / post-exploitation.** Token-context mismatch (a medium-IL process suddenly holding the `SYSTEM` token), and parent/child windows whose type flags change unexpectedly during creation.
- **Crash forensics.** Desktop-heap OOB writes frequently surface as `win32kfull` bugchecks; correlate `0x800` console flags on windows that were not legitimately console windows.

## Mitigation

- **Apply the January 2022 cumulative update** that fixes CVE-2022-21882. The corrected code re-checks the console-window flag (`0x800`) before `xxxClientAllocWindowClassExtraBytes` completes and fails the operation if the flag changed during the callback, closing the offset/pointer confusion across all reaching wndprocs.
- **Win32k syscall filtering.** For processes that do not need GUI syscalls (many service and browser-renderer processes), enable the Win32k system-call disable mitigation policy to remove the entire attack surface. See [Disable Win32k system calls](../mitigation/disable-win32k-system-calls.md).
- **Type isolation / hardening.** Modern win32k builds use [type isolation](win32k-type-isolation-mitigation.md) to segregate window objects and reduce the value of confused fields.
- **Defense in depth.** HVCI/KMCI and credential-theft monitoring reduce the payoff of the data-only token-swap stage even if the primitive is reached.

## References

- [CVE-2022-21882: Win32k Window Object Type Confusion — Project Zero 0-days In-the-Wild RCA](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2022/CVE-2022-21882.html)
- [Inside Win32k Exploitation: Analysis of CVE-2022-21882 and CVE-2021-1732 — Unit 42 (Part 2)](https://unit42.paloaltonetworks.com/win32k-analysis-part-2/)
- [Inside Win32k Exploitation: Background and Methodologies — Unit 42 (Part 1)](https://unit42.paloaltonetworks.com/win32k-analysis-part-1/)
- [Analysis of CVE-2022-21882: Win32k Window Object Type Confusion Exploit — Core Labs](https://www.coresecurity.com/core-labs/articles/analysis-cve-2022-21882-win32k-window-object-type-confusion-exploit)
