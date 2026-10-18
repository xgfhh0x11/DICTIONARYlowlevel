# /GS stack cookie

> MSVC's compiler-inserted stack canary (`__security_cookie`) that detects return-address overwrites from stack buffer overruns and aborts the process before the function returns.

## Mechanism

!!! note "The invariant"
    A stack-based buffer overrun that wants to hijack control flow must, on x86/x64,
    overwrite the saved return address — which sits at a *higher* address than the
    local buffers, between them and the caller's frame. `/GS` places a secret
    *security cookie* on the stack **between the local buffers and the saved return
    address / frame pointer**. A linear overflow that reaches the return address must
    first pass through the cookie slot and corrupt it. On function exit the prologue's
    stored cookie is XOR-checked against the per-module master cookie; if they differ,
    the overrun is assumed and the process is terminated *before* the corrupted
    return address is ever used. The security rests on the attacker not knowing the
    cookie value (it is randomized at module load).

The master cookie is a global, `__security_cookie`, initialized once per module. The
default CRT entry points (`mainCRTStartup`, `wmainCRTStartup`, `WinMainCRTStartup`,
`wWinMainCRTStartup`, `_DllMainCRTStartup`) call `__security_init_cookie`, which seeds
it from sources such as the system time, process/thread IDs, and `QueryPerformanceCounter`
— so the value differs every run and across modules. On x64, frame unwinding also
re-validates the cookie, and on x86 a cookie additionally protects the address of a
function's exception handler (checked during unwind).

The compiler only instruments functions that contain a *GS buffer*: an array larger
than 4 bytes with more than two non-pointer elements, a pointer-free struct larger
than 8 bytes, an `_alloca` allocation, or any aggregate containing one of those. To
defeat overwrites of *parameters*, the prologue also copies "vulnerable parameters"
(pointers, references, GS buffers) below the buffer storage so an overrun can't reach
them before use.

## Walkthrough

Compile a vulnerable function and inspect the generated cookie logic. `/GS` is **on by
default** in MSVC; `/GS-` disables it.

```c
// gs.c  —  cl /c /FAsc /O2 gs.c   (produces gs.asm)
#include <string.h>
void vulnerable(const char *str) {
    char buffer[16];
    strcpy(buffer, str);   // classic overrun
}
```

The relevant prologue/epilogue in the listing (`/FAsc`) looks like:

```asm
vulnerable PROC
    sub     rsp, 38h
    mov     rax, QWORD PTR __security_cookie   ; load per-module master cookie
    xor     rax, rsp                           ; mix with frame address
    mov     QWORD PTR [rsp+28h], rax           ; store frame cookie above buffer
    ...                                         ; strcpy into buffer
    mov     rcx, QWORD PTR [rsp+28h]
    xor     rcx, rsp                            ; un-mix
    call    __security_check_cookie             ; compare vs __security_cookie
    add     rsp, 38h
    ret     0
vulnerable ENDP
```

`__security_check_cookie` compares the recovered value against `__security_cookie`; on
mismatch it calls `__report_gsfailure`, which raises a fast-fail
(`__fastfail(FAST_FAIL_STACK_COOKIE_CHECK_FAILURE)` / `int 29h`) and the process dies.

??? example "Observed crash at runtime"
    ```
    > gs.exe AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
    (1a2c.0b40): Security check failure or stack buffer overrun - code c0000409 (!!! second chance !!!)
    Subcode: 0x2 FAST_FAIL_STACK_COOKIE_CHECK_FAILURE
    ```

    The status code `0xC0000409` (STATUS_STACK_BUFFER_OVERRUN) is the canonical
    signature of a tripped `/GS` cookie (and of `__fastfail` in general).

To confirm the cookie symbol exists in a binary, dump imports/symbols:

```
> dumpbin /SYMBOLS gs.obj | findstr security
... __security_cookie
... __security_check_cookie
... __security_init_cookie
```

## Detection

- A crash with exception code `0xC0000409` (`STATUS_STACK_BUFFER_OVERRUN`) and subcode
  `FAST_FAIL_STACK_COOKIE_CHECK_FAILURE` (0x2) is the kernel/WER signature of a
  detected cookie mismatch.
- The presence of `__security_cookie` / `__security_check_cookie` references and the
  characteristic `xor rsp` mixing in a function prologue indicate `/GS` coverage.

## Mitigation

`/GS` only detects *linear* overwrites that pass through the cookie slot. It does **not**
stop:

!!! warning "Known limitations"
    - **Targeted writes** that skip the cookie (e.g. arbitrary write, off-by-one into
      an adjacent object, vtable corruption inside the same object).
    - **Cookie disclosure**: leaking `__security_cookie` (info leak / format string)
      lets the attacker rewrite the same value, defeating the check — see
      `stack-canary-leak` and `format-string-canary-leak`.
    - Functions the compiler deems not to contain a GS buffer are left uninstrumented.

    Microsoft layers `/GS` with SEHOP, `/SAFESEH`, ASLR, Control Flow Guard, and
    hardware shadow stacks (CET) so that even a return-address overwrite is constrained
    downstream.

## References

- [/GS (Buffer Security Check) — Microsoft Learn](https://learn.microsoft.com/en-us/cpp/build/reference/gs-buffer-security-check?view=msvc-170)
- [GS cookie protection – effectiveness and limitations — MSRC](https://msrc-blog.microsoft.com/2009/03/16/gs-cookie-protection-effectiveness-and-limitations/)
