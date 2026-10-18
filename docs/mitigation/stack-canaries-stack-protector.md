# Stack canaries / Stack Protector

> The compiler stores a secret guard value (`__stack_chk_guard`) between local buffers and the saved return address; a sequential stack overflow must clobber the guard, and the epilogue aborts via `__stack_chk_fail()` if the value changed.

## Mechanism

!!! note
    Conceptual: WHY it works, the invariant/theory.

A linear stack buffer overflow overwrites memory from low to high
addresses: it walks past the end of a local array, over the saved frame
pointer, and into the saved return address. The stack protector (SSP,
originally StackGuard / ProPolice) inserts a **canary** — a secret,
word-sized value — into the frame *between* the local variables and the
saved return address.

The invariant: **to reach the return address with a contiguous overflow,
the attacker must first overwrite the canary.** On function exit the
epilogue reloads the in-frame canary and compares it against the trusted
master copy in `__stack_chk_guard`. If they differ, control transfers to
`__stack_chk_fail()`, which aborts the process before the corrupted return
address is ever used. The return address is therefore protected *as long
as the attacker cannot reproduce the canary value*.

Strength comes from the canary's unpredictability. The master value is
initialized once (typically from the kernel-provided random bytes in the
auxiliary vector at process startup on Linux/glibc) and held in
`__stack_chk_guard`. On x86-64 glibc reads it from the thread pointer
(`%fs:0x28`); on AArch64 it lives at a fixed TLS offset. A random
word-sized canary forces a blind attacker to guess among 2^64 (or 2^32 on
32-bit) values. Some implementations also use a **terminator canary**
containing bytes like `0x00` (NUL), `0x0a` (LF), `0xff` so that
string-based overflow primitives (`strcpy`, `gets`) cannot copy through
the canary.

What the canary does **not** stop: non-contiguous writes (arbitrary write
primitives that skip over the canary), overflows that only corrupt other
locals/pointers below the canary, and attacks that first *leak* the canary
(e.g. a format-string or info leak — see
stack-canary-leak and
format-string-canary-leak) and then forge
it.

GCC/Clang expose coverage levels:

- **-fstack-protector** — instrument only functions with a character array
  of at least 8 bytes (tunable via `--param=ssp-buffer-size=N`) or an
  `alloca`. Minimal coverage, minimal cost.
- **-fstack-protector-strong** — also instrument functions that declare
  *any* local array (any type, including in structs/unions), take the
  address of a local, or use local register variables. Good
  coverage/performance trade-off; used by Chrome OS and merged into the
  Linux kernel (`CONFIG_STACKPROTECTOR_STRONG`).
- **-fstack-protector-all** — every function; highest cost, often overkill.

## Walkthrough

Compile a vulnerable program with the strong protector and inspect the
emitted prologue/epilogue:

```bash
cat > vuln.c <<'EOF'
#include <string.h>
void copy(const char *s) {
    char buf[16];
    strcpy(buf, s);   /* overflow if s is longer than 16 */
}
int main(int argc, char **argv) { if (argc > 1) copy(argv[1]); }
EOF
cc -O1 -fstack-protector-strong -c vuln.c -o vuln.o
objdump -d vuln.o | sed -n '/<copy>:/,/ret/p'
```

Expected (x86-64 glibc) shows the canary load from `%fs:0x28` in the
prologue and the XOR/check before `ret`:

```
mov    %fs:0x28,%rax        ; load master canary
mov    %rax,-0x8(%rbp)      ; store into frame, just below ret addr
...
mov    -0x8(%rbp),%rax      ; reload frame canary
xor    %fs:0x28,%rax        ; compare to master (0 if unchanged)
je     <ok>
call   __stack_chk_fail     ; mismatch -> abort
```

Now trigger the overflow at runtime:

```bash
cc -O1 -fstack-protector-strong vuln.c -o vuln
./vuln "$(python3 -c 'print("A"*64)')"
```

Expected output (process aborts before returning):

```
*** stack smashing detected ***: terminated
Aborted (core dumped)
```

For comparison, building with `-fno-stack-protector` removes the guard
and the same input instead corrupts the return address silently (likely a
plain segfault or hijacked control flow):

```bash
cc -O1 -fno-stack-protector vuln.c -o vuln_nossp
./vuln_nossp "$(python3 -c 'print("A"*64)')"
# Segmentation fault (core dumped)   <- no "stack smashing detected"
```

??? example "Minimal freestanding __stack_chk_guard / __stack_chk_fail (embedded)"
    On bare-metal targets without libc you must provide the symbols
    yourself; pick a random guard at init rather than a constant:

    ```c
    /* WARNING: 0xDEADBEEF is a placeholder; seed from a real entropy
       source at startup, never ship a constant canary. */
    unsigned long __stack_chk_guard = 0xDEADBEEF;

    __attribute__((noreturn))
    void __stack_chk_fail(void) {
        /* halt: disable IRQs and trap */
        __asm__ volatile("cpsid i");   /* ARM: mask interrupts */
        for (;;) { __asm__ volatile("bkpt #0"); }
    }
    ```

## Detection

- `checksec --file=./vuln` (or `readelf -s | grep __stack_chk`) reports
  whether a binary references `__stack_chk_fail`, i.e. whether the
  protector is present.
- The runtime message `*** stack smashing detected ***` (glibc) on stderr
  and a `SIGABRT` indicate a caught overflow.

## Mitigation

- Build with `-fstack-protector-strong` (preferred default) or
  `-fstack-protector-all` for high-assurance code; the kernel uses
  `CONFIG_STACKPROTECTOR` / `CONFIG_STACKPROTECTOR_STRONG`.
- Combine with non-executable stack
  ([no-execute-data-execution-prevention](no-execute-data-execution-prevention.md)),
  ASLR
  ([address-space-layout-randomization](address-space-layout-randomization.md)),
  and `FORTIFY_SOURCE`
  ([fortify-source](fortify-source.md)) — canaries alone do not stop
  leaks or non-linear writes.
- On AArch64, pointer-authenticated return addresses
  ([arm-pointer-authentication](arm-pointer-authentication.md)) complement
  or replace the canary for return-address protection.

## References

- [OSDev Wiki: Stack Smashing Protector](https://wiki.osdev.org/Stack_Smashing_Protector)
- ["Strong" stack protection for GCC — LWN.net](https://lwn.net/Articles/584225/)
- [MCU on Eclipse: Stack Canaries with GCC](https://mcuoneclipse.com/2019/09/28/stack-canaries-with-gcc-checking-for-stack-overflow-at-runtime/)
