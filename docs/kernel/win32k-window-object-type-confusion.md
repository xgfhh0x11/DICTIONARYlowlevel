# Win32k Window Object Type Confusion (CVE-2021-1732)

> A win32kfull LPE where a user-mode callback during `xxxCreateWindowEx` leaves a window's extra-bytes storage mode and its flag out of sync, confusing a kernel offset for a pointer and yielding OOB write -> arbitrary R/W -> SYSTEM.

## Mechanism

!!! note "Bug class: flag/type desync across a user-mode callback"
    A window object (`tagWND`) can store its class "extra bytes" in **two modes**:

    - **Mode 1** — buffer in the user-space heap, with a raw pointer kept in
      `tagWND.pExtraBytes`.
    - **Mode 2** — buffer in the kernel desktop heap (set up by `NtUserConsoleControl`),
      where `pExtraBytes` holds an **offset** into the desktop heap and an `extraFlag`
      bit marks it as offset-based.

    During `xxxCreateWindowEx`, win32k calls back to user mode via
    `xxxClientAllocWindowClassExtraBytes`. The vulnerability is that an attacker, **inside
    that callback**, can switch the window from Mode 1 to Mode 2 (set the offset flag) and
    return an arbitrary value through `NtCallbackReturn`. When the kernel resumes it writes
    that arbitrary value into `pExtraBytes` **without clearing the just-set flag** — so the
    field is now an attacker-chosen number that the kernel later interprets as a trusted
    desktop-heap *offset*. The data value and its type flag are out of sync: an offset is
    confused for a pointer-ish quantity, breaking memory safety within (and beyond) the
    desktop heap.

## Walkthrough

High-level, from public root-cause analyses (Project Zero ITW, DBAppSecurity/iamelli0t).
Exploited in the wild by the BITTER APT in early 2021.

1. **Hook the callback**: redirect the `xxxClientAllocWindowClassExtraBytes` slot via
   `PEB.KernelCallbackTable` so attacker code runs during window creation.
2. **Desync the flag**: inside the hook, call `NtUserConsoleControl` to set the
   offset-mode flag, then `NtCallbackReturn` a controlled value. The kernel commits the
   value but leaves the flag set.
3. **OOB write**: use the resulting confusion to overwrite a neighbouring window's
   `cbWndExtra` (extra-bytes length) with a large value, so that window can now read/write
   far past its real bounds.
4. **Arbitrary read**: corrupt the victim window's menu pointer (`spMenu`) and read kernel
   memory in chunks via `GetMenuBarInfo`.
5. **Arbitrary write**: drive controlled writes through the over-long extra bytes using
   `SetWindowLongPtr`.
6. **Privesc**: leak `EPROCESS`/token addresses and copy the SYSTEM process token over the
   exploiting process's token.

!!! warning "Re-introduced as CVE-2022-21882"
    The same callback/flag desync pattern returned in **CVE-2022-21882** after the original
    fix, underscoring that the underlying class is the user-mode-callback re-entrancy, not
    a single offset check.

## Detection

- Anomalous writes to a process's own `PEB.KernelCallbackTable`, or callback entries
  pointing outside `user32.dll`.
- `NtUserConsoleControl` invoked **from within** a window-creation callback, paired with
  `NtCallbackReturn` returning large/unusual values.
- The signature primitive chain: a window's `cbWndExtra` ballooning to a huge value,
  followed by `GetMenuBarInfo` reads and `SetWindowLongPtr` writes against unexpected
  handles from a low-privileged process.
- Post-exploitation: integrity/token elevation of a process that had just performed heavy
  USER32 window activity.

## Mitigation

- **Patch** CVE-2021-1732 (Feb 2021) and CVE-2022-21882 (Jan 2022). The fix re-validates
  the extra-bytes storage mode after the callback rather than trusting pre-callback state.
- Enable **Win32k system-call filtering** for processes that do not need GDI/USER to remove
  the callback-reachable surface.
- Defence-in-depth: HVCI/VBS, SMEP/SMAP, and Credential Guard reduce the value of the
  resulting kernel R/W and token-theft step.

## References

- [CVE-2021-1732 RCA — Google Project Zero (0-days in the wild)](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-1732.html)
- [CVE-2021-1732: win32kfull xxxCreateWindowEx callback OOB — iamelli0t](https://iamelli0t.github.io/2021/03/25/CVE-2021-1732.html)
- [Inside Win32k Exploitation Part 2: CVE-2022-21882 and CVE-2021-1732 — Unit 42](https://unit42.paloaltonetworks.com/win32k-analysis-part-2/)

## See also

- [eprocess-token-stealing.md](eprocess-token-stealing.md)
- [access-token-theft-via-arbitrary-kernel-r-w.md](access-token-theft-via-arbitrary-kernel-r-w.md)
- [convert-write-where-to-write-what-where-via-gdi-objects.md](convert-write-where-to-write-what-where-via-gdi-objects.md)
