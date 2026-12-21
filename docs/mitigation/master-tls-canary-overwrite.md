# Master/TLS Canary Overwrite

> When a stack overflow is long enough to reach the thread's TLS-resident "master" canary, an attacker can overwrite both the on-stack copy and the reference value, so the forged canary still passes `__stack_chk_fail`.

## Mechanism

!!! note
    Glibc's stack protector works by an **equality invariant**: the value
    written above local buffers (the on-stack canary) must match a per-thread
    reference held in Thread-Local Storage. On x86-64 that reference is the
    `stack_guard` field of `tcbhead_t`, read via `%fs:0x28`
    (x86-32: `%gs:0x14`). The epilogue compares the stack copy against
    `%fs:0x28`; a mismatch calls `__stack_chk_fail` and aborts. The defender's
    blind spot: the TLS block for a thread is allocated **adjacent to that
    thread's stack**. A sufficiently large overflow can therefore reach the
    TLS and overwrite the *reference* canary too. If the attacker sets the
    stack copy and the TLS `stack_guard` to the **same** chosen value, the
    comparison succeeds and the check is silently defeated — no leak of the
    real canary required.

The master canary is initialised once from kernel-supplied randomness
(`_dl_random`) via `_dl_setup_stack_chk_guard()` / `THREAD_SET_STACK_GUARD`,
and its low byte is `0x00` so string operations truncate on it (which also
makes it harder to leak via string reads).

## Walkthrough

Where the values live (x86-64):

```text
__stack_chk_guard  -> process master value (non-threaded path)
%fs:0x28           -> tcbhead_t.stack_guard  (per-thread reference)
[ ... buffer ... ][ saved canary ]   <- on-stack copy compared in epilogue
```

Function epilogue (conceptual, as GCC emits it):

```asm
        mov   rax, [rbp-0x8]
        sub   rax, fs:0x28        ; compare on-stack copy to TLS reference
        jne   .fail               ; -> __stack_chk_fail (abort)
        ; ... normal return ...
.fail:  call  __stack_chk_fail
```

!!! warning
    The overwrite-both technique only applies when the overflow primitive is
    long and contiguous enough to span from the vulnerable buffer through the
    saved canary and into the thread's TLS `stack_guard`. This is a property
    of the thread-stack/TLS adjacency for *spawned* threads; it is conceptual
    here, not a turnkey exploit. The simpler, more common bypass is a
    [stack canary leak](stack-canary-leak.md) — reading the value rather than
    rewriting the reference.

??? example "Two distinct bypass families"
    ```text
    1. Leak then reuse:   info-leak the canary, write it back verbatim.
                          (see stack-canary-leak, format-string-canary-leak)
    2. Overwrite master:  overflow far enough to clobber TLS stack_guard,
                          set on-stack copy == TLS copy == attacker value.
    3. Brute force:       fork-without-re-randomize servers -> guess byte by
                          byte (see byte-by-byte-canary-brute-force).
    ```

    Family (2) is what "master/TLS canary overwrite" names: the reference,
    not just the copy, is attacker-controlled.

## Mitigation

Treat the canary reference as something an overflow can reach: keep
[stack-canaries / stack-protector](stack-canaries-stack-protector.md)
(`-fstack-protector-strong`) enabled so the buffer is guarded at all, but
recognise it does not stop a contiguous overwrite of TLS. Layout hardening
(guard pages between stack and TLS) and bounds-checked copies (FORTIFY)
shrink the window. The canary defends against *blind* overflows; pair it with
leak-resistant design since a leak (or a reachable master) collapses it.

## References

- [Stack canary — CTF Wiki](https://ctf-wiki.mahaloz.re/pwn/linux/mitigation/canary/)
- [glibc part of stack protector (Jakub Jelinek, libc-hacker)](https://sourceware.org/legacy-ml/libc-hacker/2005-06/msg00011.html)
