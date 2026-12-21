# Race condition

> Two or more code sequences access a shared resource without enforced exclusivity/atomicity, and a timing window lets one interfere with the other — CWE-362.

## Mechanism

!!! note "The invariant"
    A correct concurrent operation on a shared resource needs two guarantees that a race condition violates:

    - **Exclusivity** — while one code sequence operates on the resource, no other sequence may modify it.
    - **Atomicity** — the operations on the resource happen as one indivisible unit; no concurrent thread/process can execute against the same resource "in the middle."

    CWE-362 defines a race condition as a "concurrent code sequence that requires temporary, exclusive access to a shared resource, but a timing window exists in which the shared resource can be modified by another code sequence operating concurrently." That window — between when one sequence *begins* using the resource and *finishes* — is the exploitable gap. An **interfering code sequence** (a second thread, another process, or attacker-controlled code) slips in and mutates state the first sequence assumed was stable.

    Memory-safety bugs (use-after-free, double-free, out-of-bounds) become *reachable* when a check and the use it guards are not atomic: the resource passes the check, the attacker races in to invalidate it, then the use proceeds on now-invalid state. This is why a race is rarely the end goal — it is the *primitive* that turns a benign code path into a UAF/OOB at a controlled instant. In the kernel this is the TOCTOU and multi-variable race class; in userspace it is shared globals, files with predictable names, and unsynchronized data structures.

## Walkthrough

The canonical demonstrative example (from CWE-362) is a lost-update race on a shared counter. Two threads each read a balance, compute, and write back — with no lock the read/modify/write is not atomic:

```c
#include <pthread.h>
#include <stdio.h>

long balance = 100;          /* shared resource */

void *withdraw(void *arg) {
    long b = balance;        /* CHECK/READ  */
    if (b >= 100) {          /* timing window opens here */
        b = b - 100;         /* compute */
        balance = b;         /* WRITE — non-atomic with the read */
    }
    return NULL;
}

int main(void) {
    pthread_t t1, t2;
    pthread_create(&t1, NULL, withdraw, NULL);
    pthread_create(&t2, NULL, withdraw, NULL);   /* both read 100 before either writes */
    pthread_join(t1, NULL); pthread_join(t2, NULL);
    printf("balance = %ld\n", balance);
    return 0;
}
```

Build with ThreadSanitizer to make the race observable rather than relying on luck:

```bash
$ gcc -fsanitize=thread -g race.c -o race -lpthread
$ ./race
```

Expected: TSan reports a data race on `balance`, and across runs the final balance is non-deterministic (often `0` even though two `100`-withdrawals from `100` should be impossible):

??? example "ThreadSanitizer output (abridged)"
    ```
    ==================
    WARNING: ThreadSanitizer: data race (pid=5123)
      Write of size 8 at 0x... by thread T2:
        #0 withdraw race.c:12
      Previous read of size 8 at 0x... by thread T1:
        #0 withdraw race.c:8
      Location is global 'balance' of size 8
    ==================
    balance = 0
    ```
    Both threads read `100`, both pass the `>= 100` check, both write `0`: one withdrawal was silently lost. The same shape — a stale value surviving across a window — is what enables a UAF when the "value" is a freed pointer.

!!! warning "Bruteforce is not always enough"
    A single-variable race often yields to brute force (spin both sides in a loop until the order flips). **Multi-variable races**, where two memory accesses in one thread must both land inside the other thread's window, can be practically impossible to hit by chance — the per-thread execution times don't overlap. Real exploits widen the window deliberately (CPU pinning, cache pressure, page faults, scheduler manipulation, or raising interrupts) so `|T1 + T_extend| > |T2|`.

## Detection

- **ThreadSanitizer** (`-fsanitize=thread`) and Helgrind/DRD (Valgrind) flag unsynchronized shared-memory accesses at runtime.
- Static analysis (CodeQL, Coverity) flags check-then-act and read-modify-write patterns on shared state without a held lock.
- Code review: look for shared globals/files touched outside a lock, and for a security check separated by any blocking/yielding call from the use it guards (TOCTOU).

## Mitigation

- Make the critical section atomic: hold a mutex/spinlock across the whole read-modify-write, or use atomic operations / compare-and-swap.
- Eliminate the window: operate on a private copy, or on a handle that cannot be revoked mid-use (e.g. open an fd once and operate on it rather than re-resolving a path — `openat`/`O_NOFOLLOW`).
- Prefer message passing or immutable data over shared mutable state.

## References

- [CWE-362: Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition') (MITRE)](https://cwe.mitre.org/data/definitions/362.html)

Related kernel-category techniques that build on this primitive: [scheduler-based race exploitation](../kernel/scheduler-based-race-exploitation.md), [EXPRACE interrupt-raising kernel race](../kernel/exprace-interrupt-raising-kernel-race.md), [double-fetch user/kernel TOCTOU](../kernel/double-fetch-user-kernel-toctou.md).
