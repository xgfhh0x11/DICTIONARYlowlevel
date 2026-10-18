# SafeSEH

> A compile/link-time Windows defense that embeds a read-only table of an image's legitimate exception-handler entry points so the OS can reject a corrupted SEH handler pointer before dispatching to it.

## Mechanism

!!! note
    On 32-bit x86 Windows, a thread's structured-exception-handler (SEH) records
    live **on the stack**: each record holds a *next* pointer and a *handler*
    function pointer. A stack buffer overflow can overwrite a record, and when an
    exception is then raised the dispatcher walks the chain and **calls the
    attacker-controlled handler pointer** — classic SEH-overwrite code execution
    that sidesteps a [stack cookie](gs-stack-cookie.md) by triggering before the
    cookie is checked.

    SafeSEH closes this by having the linker (`/SAFESEH`) emit a **table of every
    valid exception-handler entry point** in the image, recorded in the PE load
    configuration directory (`SEHandlerTable` / `SEHandlerCount`). At dispatch
    time the OS checks the candidate handler against this table; a pointer that
    isn't a registered handler is rejected and never invoked. The boundary holds
    because the set of legitimate handlers is fixed **at build time** in
    read-only metadata the attacker cannot extend at runtime.

SafeSEH is x86-only: on x64/ARM, exception handlers are described by
table-based unwind data (`PDATA`/`XDATA`) rather than stack-walked pointers, so
the SEH-overwrite class does not apply the same way.

## Walkthrough

Conceptual, from Microsoft's linker docs and MSRC's SEHOP write-up.

1. **Build with the flag.** `/SAFESEH` (or `.SAFESEH` for hand-written MASM
   handlers) tells the linker to collect handler entry points:

   ```text
   link /SAFESEH app.obj         # emit SEHandlerTable in the load config
   ```

   The image then exports two linker-generated symbols conceptually equivalent
   to `__safe_se_handler_table[]` (base) and `__safe_se_handler_count`.

2. **At dispatch.** When an exception fires, the dispatcher takes the handler
   pointer from the on-stack record and verifies it is one of the addresses in
   the image's safe-handler table.

3. **Attacker's overwrite fails.** An overwritten handler now points at a stack
   buffer, heap spray, or arbitrary code — **not** a registered handler — so the
   check fails and the handler is never called.

!!! warning
    The protection is only as complete as the image it covers. The linker
    **cannot** mark an existing binary after the fact; metadata must be added at
    build time. If *any* module in the process was built without SafeSEH (legacy
    DLL, old toolchain), its handlers aren't in a table, and depending on
    enforcement policy a handler pointing into that module — or outside all
    images — can still be a viable target. This gap is exactly why
    [SEHOP](sehop.md) (runtime chain-integrity validation) was introduced as a
    complementary, recompile-free defense.

## Detection

SafeSEH itself is silent until enforcement blocks a handler; the practical
signals are **posture audit** and **crash telemetry**. Audit binaries for the
presence of the safe-SEH table (PE load-config has a non-zero `SEHandlerCount`)
to find modules built without `/SAFESEH`. At runtime, an SEH-overwrite attempt
typically yields a process crash / Windows Error Reporting event with an
access-violation in the exception-dispatch path, or an EDR exploit-guard alert
on a corrupted exception chain. Hunt for unexpected legacy 32-bit modules
lacking the table in otherwise hardened processes.

## Mitigation

- **Compile/link with `/SAFESEH`** for all 32-bit x86 modules, and use
  `.SAFESEH` to register MASM handlers; avoid `/SAFESEH:NO`.
- **Eliminate non-SafeSEH modules** from sensitive processes; mixed loads are
  the principal weakness.
- **Layer additional defenses:** enable [SEHOP](sehop.md) to validate the
  handler chain at runtime regardless of how modules were built, keep
  [stack cookies](gs-stack-cookie.md) and DEP/ASLR on, and prefer 64-bit builds
  where the table-based unwind model removes the overwrite class.
- **Known-bypass caveats:** historic bypasses leveraged a single non-SafeSEH
  module, handlers placed outside any image, or chaining through code that
  re-enabled the path. SafeSEH narrows the SEH-overwrite primitive but does not
  retire it across a heterogeneous process.

## References

- [/SAFESEH (Image has Safe Exception Handlers) — Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/reference/safeseh-image-has-safe-exception-handlers?view=msvc-170)
- [Preventing the Exploitation of SEH Overwrites with SEHOP — Microsoft MSRC](https://www.microsoft.com/en-us/msrc/blog/2009/02/preventing-the-exploitation-of-structured-exception-handler-seh-overwrites-with-sehop)
- [win32: Safe Structured Exception Handling — Yasm Manual](https://www.tortall.net/projects/yasm/manual/html/objfmt-win32-safeseh.html)
