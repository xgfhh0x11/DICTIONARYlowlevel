# Position Independent Executable

> Building the main program as an `ET_DYN` object (`-fPIE -pie`) lets the loader place its text/data at a randomized base, extending ASLR to the executable itself instead of leaving the binary at a fixed address.

## Mechanism

!!! note "Why it works"
    [ASLR](address-space-layout-randomization.md) randomizes the base of the
    stack, heap, mmap region, and shared libraries — but a *non-PIE* binary is an
    `ET_EXEC` ELF with **absolute** load addresses baked into its program
    headers, so the kernel must map its text and data at the fixed virtual
    address the linker chose. That gives an attacker a stable island of known
    code and data (gadgets, the GOT/PLT, global function pointers) even when
    everything else moves.

    A **Position Independent Executable** is compiled and linked as an `ET_DYN`
    object — the same ELF type as a shared library — using only PC-relative
    addressing and a GOT for symbol references. Because nothing in the image
    assumes a fixed load address, the loader is free to choose a **random base**
    for the executable, exactly as it already does for `.so` libraries. Function
    "addresses" in a PIE are really *offsets* the loader resolves once it picks
    the base.

    The invariant: with PIE, **no part of the process image sits at a
    compile-time-known address.** This closes the last fixed region, so a single
    info leak (rather than a known absolute) becomes a prerequisite for reliable
    code-reuse — making PIE the piece that lets ASLR cover the whole address
    space.

## Walkthrough

**1. Build with and without PIE and compare the ELF type.**

```text
$ gcc -no-pie -fno-pie demo.c -o demo_nopie
$ gcc -fPIE -pie       demo.c -o demo_pie     # default on most modern distros

$ readelf -h demo_nopie | grep Type
  Type:                              EXEC (Executable file)

$ readelf -h demo_pie   | grep Type
  Type:                              DYN (Position-Independent Executable file)
```

`ET_EXEC` ⇒ fixed base; `ET_DYN` ⇒ relocatable, ASLR-eligible. (`file` reports
the PIE as "ELF ... shared object" for the same reason — it is an `ET_DYN`.)

**2. Confirm with a hardening inventory.** `checksec` reads the `e_type` field;
`DYN` indicates PIE:

```text
$ checksec --file=./demo_pie
RELRO        STACK CANARY  NX     PIE        ...
Full RELRO   Canary found  NX en  PIE enabled

$ checksec --file=./demo_nopie
...                                No PIE (0x400000)
```

The literal `0x400000` is the classic fixed x86-64 `ET_EXEC` base — a free
known address for an attacker.

**3. Watch the base move (PIE) vs stay (non-PIE).** With ASLR on
(`/proc/sys/kernel/randomize_va_space = 2`):

```text
$ for i in 1 2 3; do ./demo_pie   & sleep 0.05; grep " r-xp .*demo_pie"  /proc/$!/maps | head -1; done
55e6a1c1f000-...  r-xp ...  demo_pie
560b3f4aa000-...  r-xp ...  demo_pie     # base differs each run

$ for i in 1 2 3; do ./demo_nopie & sleep 0.05; grep " r-xp .*demo_nopie" /proc/$!/maps | head -1; done
00400000-...      r-xp ...  demo_nopie
00400000-...      r-xp ...  demo_nopie   # always 0x400000
```

!!! warning "PIE costs entropy/perf and is not free of leaks"
    On 32-bit, PIE base entropy is small enough to brute-force. PIE also adds
    GOT-indirection overhead, historically heavier on register-starved x86-32.
    And PIE only *hides* the base — it does nothing once an address is leaked.

## Detection

Trivial to inventory statically: `readelf -h` (`Type: DYN`), `file`
("shared object"), or `checksec`/`hardening-check` ("PIE enabled" /
"Position Independent Executable: yes"). A `DYN` with an `INTERP` segment and an
entry point is a PIE; a `DYN` without `INTERP` is an ordinary shared library.

## Mitigation

(*Residual risk / bypass.*) PIE is only as strong as the ASLR entropy behind it
and the absence of leaks. A single
pointer leak reveals the random base
and re-enables fixed-offset ROP. Low-entropy bases invite
ASLR brute force, and partial-overwrite tricks such as
offset2lib /
partial pointer overwrite
can defeat or sidestep the randomization without a full leak.

## References

- Oracle Linux Security Guide. *Position-Independent Executables.* —
  <https://docs.oracle.com/en/operating-systems/oracle-linux/6/security/ol_pie_sec.html>
- Baeldung on Linux. *Checking Whether a Linux Executable Is Position-Independent.* —
  <https://www.baeldung.com/linux/check-position-independent-executable>
