# Signal handler race condition

> A signal handler interrupts non-reentrant code (or shares state with it), so async delivery corrupts global/heap structures — CWE-364.

## Mechanism

!!! note "The invariant"
    A signal handler can fire **asynchronously at any instruction boundary**, including in the middle of another function. If the handler touches state that the interrupted code was also mid-modifying — global/static variables, or internal allocator metadata — the result is a data race with no lock to serialize it. The classic case: a handler calls a function that is **not async-signal-safe**.

    The async-signal-safe set (see `man 7 signal-safety`) is small and excludes `malloc()`, `free()`, `printf()`/`syslog()`, and most of libc, because those keep internal state (e.g. the heap free-list, stdio buffers) under no signal-safe lock. If `main` is inside `malloc()` when a signal arrives and the handler calls `malloc()`/`free()` (often indirectly via `syslog()`), both run against the same half-updated heap metadata — yielding double-free, heap corruption, or a re-entrant free of an already-freed global. Per **CWE-364**, this can escalate to data corruption, code execution, or — if the interrupted code holds privileges — privilege escalation. The same handler registered for two signals (e.g. `SIGHUP` and `SIGTERM`) makes the handler effectively re-enter itself.

## Walkthrough

A handler shared by `SIGHUP` and `SIGTERM` that frees a global and logs — the CWE-364 demonstrative vulnerability:

```c
#include <signal.h>
#include <stdlib.h>
#include <syslog.h>
#include <string.h>

char *global2;
void *global1;

void sh(int sig) {
    syslog(LOG_NOTICE, "%s\n", global2);   /* syslog() -> malloc(): NOT async-signal-safe */
    free(global1);                          /* re-entrant free of a global pointer        */
    global1 = NULL;
}

int main(void) {
    global1 = malloc(8);
    global2 = strdup("msg");
    signal(SIGHUP,  sh);
    signal(SIGTERM, sh);                    /* same handler on two signals -> reentrancy   */
    while (1) pause();
}
```

Trigger the race by delivering a second signal while the first handler is still inside `syslog`/`malloc`:

```bash
$ gcc -g vuln.c -o vuln && ./vuln &
[1] 5123
$ kill -HUP 5123 ; kill -TERM 5123      # SIGTERM interrupts sh() before global1 is NULLed
```

Expected output — glibc detects the double `free()` of `global1`:

```
*** Error in `./vuln': double free or corruption (fasttop): 0x000055e2a1c1b260 ***
======= Backtrace: =========
/lib/x86_64-linux-gnu/libc.so.6(+0x777e5)[0x7f...]
======= Memory map: ========
Aborted (core dumped)
```

??? example "The safe pattern: handler only sets a flag"
    Async-signal-safety is preserved by deferring all real work to the main loop:
    ```c
    #include <signal.h>
    volatile sig_atomic_t got_signal = 0;     /* the only signal-safe shared type */

    void handler(int sig) { got_signal = 1; }  /* set-flag only; no malloc/stdio   */

    int main(void) {
        signal(SIGTERM, handler);
        for (;;) {
            if (got_signal) { /* do free()/logging here, in normal context */ }
            pause();
        }
    }
    ```
    `write(2)` is async-signal-safe and may be used in-handler; `printf`/`syslog`/`malloc`/`free` may not.

## Detection

- Static analysis: flag any call to a non-async-signal-safe function (`malloc`, `free`, `printf`, `syslog`, `setjmp`/`longjmp`) reachable from a registered handler (CERT C **SIG30-C/SIG31-C**).
- Runtime: glibc's `double free or corruption` aborts, or ASan/Valgrind reporting heap inconsistencies under signal stress, are strong indicators.

## Mitigation

- **Set a flag only.** Handlers should write a single `volatile sig_atomic_t` and return; do real work in the main loop.
- **Use only async-signal-safe functions** inside handlers (`man 7 signal-safety`).
- Block signals with `sigprocmask()`/`pthread_sigmask()` around critical sections that touch shared state; prefer `signalfd()`/self-pipe to handle signals synchronously.
- Avoid registering one handler for multiple signals when it mutates shared state.

## References

- [CWE-364: Signal Handler Race Condition (MITRE)](https://cwe.mitre.org/data/definitions/364.html)
- [signal-safety(7) — async-signal-safe functions (man7.org)](https://man7.org/linux/man-pages/man7/signal-safety.7.html)
