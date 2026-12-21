# NULL pointer dereference

> Dereferencing a pointer expected to be valid but equal to NULL, normally crashing the process — and, when address 0 is mappable, escalating to code execution.

## Mechanism

A NULL pointer dereference (CWE-476) happens when code reads or writes through a pointer it expects to be valid but which holds `NULL` (numerically address `0`). Because no object lives at address 0 on a correctly configured system, the access faults — a `SIGSEGV` in userland, a kernel oops/BSOD in the kernel.

!!! note
    The broken invariant is "this pointer was validated before use." Per CWE-476, the weakness arises from *failure to ensure pointers are correctly initialized before usage*, typically due to inadequate error handling, missing return-value checks, or unchecked external input. The standard consequence is **availability** loss: "NULL pointer dereferences usually result in the failure of the process unless exception handling ... is available and implemented." In the rare case where NULL maps to memory address `0x0` *and* privileged code can access it, "reading or writing memory becomes possible, potentially enabling code execution" — which is exactly why the kernel NULL-deref class became so dangerous (see `null-page-mapping`).

## Walkthrough

The textbook bug: a function that can return `NULL` whose result is used without a check.

```c
#include <netdb.h>
#include <string.h>

void resolve(struct in_addr addr) {
    struct hostent *h = gethostbyaddr(&addr, sizeof(addr), AF_INET);
    // gethostbyaddr() returns NULL on failure (e.g. DNS down)
    char buf[64];
    strcpy(buf, h->h_name);   // NULL deref: h may be NULL
}
```

Building and running against an unresolvable address faults:

```text
$ cc -g null.c -o null && ./null
Segmentation fault (core dumped)
```

The minimal reproducer makes the read of address 0 explicit:

```c
int main(void) {
    int *p = NULL;
    return *p;          // read at virtual address 0 -> SIGSEGV
}
```

??? example "Inspecting the fault under a debugger"
    ```
    $ gdb -q ./null
    (gdb) run
    Program received signal SIGSEGV, Segmentation fault.
    0x... in main () at null.c:3
    3       return *p;
    (gdb) p p
    $1 = (int *) 0x0
    ```

!!! warning
    Do not "fix" a NULL deref by wrapping it in a catch-all signal handler or `try/except` — that hides the logic bug and can leave the program in an inconsistent state. Fix the missing validation. In the kernel, a NULL deref is a security bug, not a mere crash, whenever the zero page can be influenced (`mmap_min_addr=0`, an LSM gap, or a controllable offset off NULL).

## Detection

- **Static analysis** flags data-flow paths where a possibly-NULL source reaches a dereference sink (CWE-476 is a high-signal static-analysis target).
- **Dynamic analysis**: AddressSanitizer and fuzzing trigger unhandled NULL conditions; robustness/fault-injection testing (low memory, missing DNS) surfaces unchecked return values.
- Crash triage: a `SIGSEGV` faulting at or near address `0x0` (or a small offset, from `obj->field` where `obj == NULL`).

## Mitigation

- Check pointers for `NULL` before dereference, especially results of functions documented to return `NULL` (`malloc`, `gethostbyaddr`, lookups).
- Verify all function return values; explicitly initialize pointer variables.
- Apply input validation to external data that influences pointer values.
- Defense in depth: keep `vm.mmap_min_addr` nonzero and enable SMEP/SMAP so a kernel NULL deref cannot be turned into code execution via a mapped zero page.

## References

- [CWE-476: NULL Pointer Dereference (MITRE)](https://cwe.mitre.org/data/definitions/476.html)
- [OWASP — Null Dereference](https://owasp.org/www-community/vulnerabilities/Null_Dereference)
