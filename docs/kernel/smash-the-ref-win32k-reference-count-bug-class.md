# Smash the Ref win32k reference-count bug class

> A family of win32k use-after-free bugs where an object is freed during a user-mode callback because a "dumb" pointer to a *child* object was never locked, even though the parent object was.

## Mechanism

!!! note
    win32k routines whose names carry the `xxx` prefix can call *out to user mode*
    (window-procedure callbacks, `xxxClient...` thunks). During that callback the
    untrusted application runs and can destroy the very objects the kernel is still
    operating on. Microsoft's historical defense is **locking**: before the callout the
    kernel bumps a reference (e.g. `ThreadLockAlwaysWithPti`, `HMAssignmentLock`) so the
    object is not truly freed — it becomes a *zombie* that persists until the lock is
    released. The Smash the Ref class (Gil Dabah) is the observation that this protection
    is applied to the **primary** object but not always to **child** objects it points to.
    A raw, manually-held pointer ("dumb pointer") to a child (a menu item array, a sub-menu,
    a property list) is left dangling when the callback frees and reallocates that child.
    The security boundary — kernel operating only on live, owned memory — is crossed because
    the lifetime guarantee covers the wrong object.

Conceptually distinct from a classic UAF in that the *bug* is a missing/incorrect reference,
not an explicit `free`-then-reuse in one code path; the free is delivered by the attacker
*inside* the legitimate callback window.

## Walkthrough

High-level pattern reconstructed from the public PoCs (gdabah/win32k-bugs, "Win32k Smash the
Ref" whitepaper). Representative shape only:

```
kernel xxxSomething(pObj):
    pChild = pObj->rgItems        // raw pointer cached on the stack
    ... HMAssignmentUnlock(...)    // <-- transitions into a user-mode callback
    ... use pChild ...            // pChild may now be dangling
```

Logical steps an analyst would reproduce:

1. Create the parent UI object (window / menu) so the kernel caches a pointer to a child
   array or sub-object.
2. Drive the kernel into an `xxx`-prefixed path that, while holding only the raw child
   pointer, performs a user-mode callout (window proc, `HMAssignmentUnlock`,
   `xxxClientFreeWindowClassExtraBytes`, etc.).
3. In the attacker-controlled callback, destroy/reallocate the child object so the cached
   pointer now points at freed or attacker-shaped memory.
4. Return to the kernel, which dereferences the stale pointer — the UAF.

??? example "Public test case 10 — UnlockNotifyWindow"
    `win32kfull!UnlockNotifyWindow` caches a pointer into `pMenu->rgItems`, recurses into
    sub-menus, and calls `win32kbase!HMAssignmentUnlock()`, which can reach user mode. An
    attacker reallocating the items array during that callback invalidates the stored
    pointer. This is one of ~13 documented cases in the public repository.

The bug class is closely related to and overlaps with [win32k user-mode callback
abuse](win32k-user-mode-callback-abuse.md) and is fundamentally a structured
[use-after-free](../primitive/use-after-free.md).

## Detection

- **Fuzzing/triage signal:** The researchers found these with **Driver Verifier** Special
  Pool + Pool Tracking enabled on `win32k*.sys`; a freed child object placed on Special Pool
  faults immediately on the stale dereference, producing a clean crashing PC inside an
  `xxx` callout path.
- **Telemetry:** EDR can flag unusual sequences of window/menu lifecycle calls
  (`SetWindowLongPtr`, `DestroyMenu`, class-extra-bytes manipulation) issued from within a
  custom window procedure of a low-integrity process.
- **Crash forensics:** bugchecks whose faulting frame is a `win32kfull!xxx*` /
  `HMAssignment*` routine dereferencing a pool pointer that no longer matches its tag are
  strong indicators of this class.

## Mitigation

- **Patch:** Microsoft progressively added the missing locks/reference handling to the
  affected child-object paths; keep win32k current.
- **Type isolation:** win32k type isolation segregates these object types into dedicated
  pools, reducing the value of the reallocation step. See
  [win32k type isolation mitigation](win32k-type-isolation-mitigation.md).
- **Attack-surface reduction:** Win32k syscall filtering (`PROCESS_MITIGATION_SYSTEM_CALL_DISABLE_POLICY`)
  removes the surface for sandboxed renderers entirely.
- **Post-corruption hardening:** KASLR, kCFG, and pool integrity raise the cost of turning
  the UAF into a usable read/write.

## References

- [Win32k – Smash The Ref (Ragestorm blog, Gil Dabah)](https://www.ragestorm.net/blogs/?p=502)
- [Win32k Smash the Ref whitepaper (PDF)](https://www.ragestorm.net/Win32k%20Smash%20the%20Ref.pdf)
- [gdabah/win32k-bugs SmashTheRef PoCs (GitHub)](https://github.com/gdabah/win32k-bugs/tree/master/SmashTheRef)
- [Exploitability Analysis: Smash the Ref Bug Class (Rapid7)](https://www.rapid7.com/blog/post/2020/09/30/exploitability-analysis-smash-the-ref-bug-class/)
- [Kernel Attacks through User-Mode Callbacks (Mandt, Black Hat, PDF)](https://media.blackhat.com/bh-us-11/Mandt/BH_US_11_Mandt_win32k_WP.pdf)
