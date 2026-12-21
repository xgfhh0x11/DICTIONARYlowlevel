# tagWND.cbWndExtra arbitrary write primitive

> Corrupting a window's `tagWND.cbWndExtra` ("extra bytes" length) so that `SetWindowLongPtr` writes past the object into the kernel desktop heap, turning a bounded window field into a controlled relative/arbitrary write (the core of CVE-2021-1732).

## Mechanism

!!! note
    Every window object (`tagWND`) can carry a block of class-defined *extra bytes*; the
    length lives in `tagWND.cbWndExtra` and the data is reachable with
    `SetWindowLongPtr`/`GetWindowLongPtr` at a caller-chosen offset, which the kernel
    bounds-checks against `cbWndExtra`. The invariant being protected is: *the offset stays
    inside the object's own extra-bytes region.* CVE-2021-1732 breaks this by desynchronizing
    a flag from the field during a user-mode callback. When `win32kfull!xxxCreateWindowEx`
    calls back into user mode via `xxxClientAllocWindowClassExtraBytes`, the attacker invokes
    `NtUserConsoleControl` to switch the window to a *console* window — which sets a flag
    (e.g. `0x800` in `dwExtraFlag`) so that `pExtraBytes` is interpreted as a **kernel desktop
    heap offset** rather than a user-mode pointer — and then `NtCallbackReturn` returns an
    attacker value that lands in the extra-bytes field while the flag stays set. The result:
    `cbWndExtra` (or the offset machinery) is now attacker-influenced, and a subsequent
    `SetWindowLongPtr` writes into kernel desktop-heap memory beyond the victim object.

This is the bridge from a state-desync win32k callback bug to a generic write-what-where on
the desktop heap, where neighboring `tagWND` objects can be precisely placed.

## Walkthrough

Conceptual reproduction from the public CVE-2021-1732 analyses (Unit 42, iamelli0t). Logical
steps and fragment-level only:

1. **Groom the desktop heap** so a *victim* window's extra bytes sit adjacent to a *manager*
   window whose fields you want to control.
2. **Hook the alloc callback:** register so that `xxxClientAllocWindowClassExtraBytes` calls
   back into your code during `CreateWindowEx`.
3. **Desync flag vs. field:** inside the callback call `NtUserConsoleControl` to set the
   console flag, then `NtCallbackReturn` an arbitrary value — the kernel writes it into the
   extra-bytes field but does **not** clear the flag.

```
xxxCreateWindowEx
  -> xxxClientAllocWindowClassExtraBytes  (user-mode callback)
       NtUserConsoleControl(...)   // flag now says "offset is kernel heap"
       NtCallbackReturn(value)     // value lands in tagWND, flag still set
  <- kernel resumes with desynced state
```

4. **Enlarge the write window:** with `cbWndExtra` effectively oversized, `SetWindowLongPtr`
   on the victim writes into the adjacent window's `tagWND` (e.g. overwrite *its*
   `cbWndExtra`), giving a relative write that is then pivoted to arbitrary write.

??? example "Pairing with an arbitrary read"
    Exploits commonly forge a fake `spmenu` (menu) in a controlled window's extra bytes and
    call `GetMenuBarInfo`, causing the kernel to dereference the fake menu and return data —
    an arbitrary *read* to complement the write. See
    [GDI bitmap arbitrary R/W primitive](gdi-bitmap-arbitrary-r-w-primitive.md) for an
    analogous read/write pairing built from a different object.

The underlying flaw is a [win32k user-mode callback abuse](win32k-user-mode-callback-abuse.md)
state desync; closely related offset confusion appears in
[win32k consolecontrol offset confusion](win32k-consolecontrol-offset-confusion.md).

## Detection

- A process that **hooks the class-extra-bytes alloc callback** and calls
  `NtUserConsoleControl` during `CreateWindowEx` from a non-console, low-integrity context is
  a strong behavioral signal.
- Anomalous `SetWindowLongPtr` offsets at or beyond a window's declared `cbWndExtra`.
- Driver Verifier / desktop-heap consistency checks catching cross-object `tagWND` writes;
  bugchecks in `win32kfull` window-field paths with corrupted neighbor `cbWndExtra`.

## Mitigation

- **Patch:** Microsoft fixed the flag/field desync in `xxxCreateWindowEx`; ensure the
  CVE-2021-1732 update (and the related CVE-2022-21882 regression fix) are installed.
- **Type isolation:** win32k type isolation separates window objects into dedicated pools,
  hindering the adjacency grooming. See
  [win32k type isolation mitigation](win32k-type-isolation-mitigation.md).
- **Surface reduction:** win32k syscall filtering for sandboxed processes removes the calling
  surface; KASLR/kCFG raise post-primitive cost.

## References

- [Inside Win32k Exploitation: CVE-2022-21882 and CVE-2021-1732 (Unit 42)](https://unit42.paloaltonetworks.com/win32k-analysis-part-2/)
- [CVE-2021-1732: xxxCreateWindowEx callback out-of-bounds (iamelli0t)](https://iamelli0t.github.io/2021/03/25/CVE-2021-1732.html)
- [CVE-2021-1732 flag setting out of sync (Project Zero 0day RCA)](https://googleprojectzero.github.io/0days-in-the-wild/0day-RCAs/2021/CVE-2021-1732.html)
