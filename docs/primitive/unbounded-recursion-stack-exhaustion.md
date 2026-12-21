# Unbounded recursion / stack exhaustion

> Recursion (or any unbounded stack growth) that lacks a guaranteed termination condition drives the stack pointer down until it exhausts the stack — crashing, or in the stack-clash variant, jumping the guard page into an adjacent mapping.

## Mechanism

CWE-674 (Uncontrolled Recursion) is the failure to control how much recursion takes
place, "consuming excessive resources, such as allocated memory or the program stack."
Every call pushes a new frame (return address, saved registers, locals) onto a stack
that grows downward toward lower addresses. With no reliable base case — or a base
case gated by a condition that never becomes true — the stack pointer marches past
the bottom of the stack region.

!!! note
    The bottom of the stack is normally protected by a **guard page**: an unmapped
    page that triggers a page fault (SIGSEGV) the instant the stack touches it,
    turning exhaustion into a clean crash. The Qualys *Stack Clash* research showed
    this protection has a hole: "if the stack-pointer 'jumps' over the guard-page --
    if it moves from the stack into another memory region without accessing the
    guard-page -- then no page-fault exception is raised." Deep recursion with large
    per-frame locals (or `alloca`/VLAs) can advance the stack pointer by more than a
    page at a time, stepping *over* the guard page and into the heap, a library
    mapping, or `mmap` region directly below — where subsequent writes corrupt
    adjacent live data. That is the relationship between plain stack exhaustion
    (DoS) and `stack-clash` (potential memory corruption / privilege escalation).

## Walkthrough

A recursion whose base case is unreachable (the classic CWE-674 shape) exhausts the
stack:

```c
#include <stdio.h>

unsigned long depth = 0;
void recurse(void) {
    char scratch[4096];   // large frame: each call advances %rsp by >4 KiB
    scratch[0] = (char)depth;
    depth++;
    recurse();            // no termination condition -> unbounded
}

int main(void) { recurse(); }
```

Expected behaviour: the process dies with a segmentation fault when the stack pointer
hits the guard page.

```
$ gcc -O0 recurse.c -o recurse
$ ./recurse
Segmentation fault (core dumped)
$ ulimit -s
8192                       # 8 MiB default stack; ~2000 frames of 4 KiB exhaust it
```

!!! warning
    The large `char scratch[4096]` is what makes this dangerous rather than merely a
    crash. Per-frame allocations bigger than the guard page (often a single 4 KiB
    page) let `%rsp` skip over the guard entirely — the Stack Clash "jump" step.
    Attacker-controlled recursion depth (e.g. deeply nested JSON/XML, recursive
    parsers, regex) turns this into a remotely triggerable denial of service, and
    when it lands on a writable neighbour, a corruption primitive.

??? example "Stack-clash style growth"
    Qualys' four-step pattern — Clash, Run, Jump, Smash — relies on routines that
    allocate large stack buffers without fully writing them (their advisory names
    glibc `vfprintf()`, `getaddrinfo()`, `__dcigettext()` and ld.so token
    expansion). Unbounded recursion is one general source of the "Jump": many frames,
    each moving `%rsp` far enough that no single access lands on the guard page,
    until the stack overlaps the region below it.

## Detection

- Fuzzing and ASan report stack-overflow on the recursive crash.
- Static analysis / code review for recursive functions lacking a depth bound or a
  termination condition reachable on every path.
- Watch for attacker-controlled inputs that drive recursion depth (nested data
  formats, recursive descent parsers).

## Mitigation

- Give every recursive routine a guaranteed exit condition, and add an explicit depth
  counter that aborts once a safe threshold is exceeded (CWE-674 mitigation).
- Convert deep recursion to iteration with an explicit, bounded heap stack.
- Compile with `-fstack-clash-protection` so the compiler probes each new page of
  stack growth, restoring the guarantee that the guard page is always touched.
- Increasing the stack limit (`ulimit -s`) only delays exhaustion; it is not a fix.

## References

- [CWE-674: Uncontrolled Recursion](https://cwe.mitre.org/data/definitions/674.html)
- [Qualys Security Advisory: The Stack Clash (CVE-2017-1000364 et al.)](https://www.qualys.com/2017/06/19/stack-clash/stack-clash.txt)
