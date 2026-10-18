# Branch Target Identification (BTI)

> ARMv8.5-A control-flow integrity that forces indirect branches in guarded pages to land only on a `BTI` "landing pad", breaking jump-oriented programming.

## Mechanism

!!! note
    JOP (jump-oriented programming) chains gadgets by abusing indirect branches
    (`BR`, `BLR`) to jump into the *middle* of functions. BTI enforces the
    invariant that **an indirect branch into a guarded page must land on an
    explicit landing-pad instruction** — otherwise the CPU faults. This shrinks
    the set of legal indirect-branch targets to a small, compiler-placed set.

    ARMv8.5-A adds a 2-bit processor-state field **`PSTATE.BTYPE`** (bits
    `PSTATE[11:10]`). When an indirect branch executes, hardware sets `BTYPE`
    according to the branch kind. Pages may carry a **Guarded Page (GP)**
    attribute in the translation tables. Inside a guarded region, while
    `PSTATE.BTYPE != 0b00`, every instruction generates a **Branch Target
    Exception** *except* a compatible landing pad — the documented allowances
    being `BRK`, `BTI`, `HLT`, `PACIASP`, and `PACIBSP`. A `BTI` instruction
    outside a guarded region (or with `BTYPE == 0b00`) executes as a `NOP`.

    The `BTI` instruction takes a target class operand controlling which branch
    types it accepts, matched against `BTYPE`:

    | BTYPE | meaning      | permitted landing instructions            |
    |-------|--------------|-------------------------------------------|
    | 0b00  | not a branch | any instruction                           |
    | 0b01  | `jc`         | `BTI jc`, `BTI j`, `BTI c`, `PACIxSP`     |
    | 0b10  | `c` (call)   | `BTI jc`, `BTI c`, `PACIxSP`              |
    | 0b11  | `j` (jump)   | `BTI jc`, `BTI j`                         |

    A compatible landing pad clears the check and lets execution continue;
    anything else raises the Branch Target Exception. Combined with Pointer
    Authentication, `PACIASP` doubles as a call landing pad, so PAC+BTI together
    cover return and forward edges.

## Walkthrough

Compile with branch protection and inspect the emitted landing pads:

```sh
$ aarch64-linux-gnu-gcc -mbranch-protection=bti -c foo.c -o foo.o
$ aarch64-linux-gnu-objdump -d foo.o | head
0000000000000000 <foo>:
   0:   d503245f        bti     c          # call landing pad at function entry
   4:   ...
```

`-mbranch-protection=standard` enables `bti` plus PAC return-address signing.
The toolchain also emits an ELF note (`GNU_PROPERTY_AARCH64_FEATURE_1_BTI`) so
the loader knows the object is BTI-clean:

```sh
$ readelf -n foo.o | grep -i feature
      Properties: AArch64 feature: BTI
```

On Linux, guarded pages are requested at map time. The kernel sets the GP
attribute when a page is mapped with **`PROT_BTI`**; the dynamic linker applies
this to executable segments of BTI-marked ELF objects:

```c
mmap(addr, len, PROT_READ | PROT_EXEC | PROT_BTI, flags, fd, off);
```

When an indirect branch lands on a non-landing-pad instruction in a guarded
page, the kernel delivers the Branch Target Exception as **`SIGILL`** with
`si_code == ILL_BTCFI`:

```text
Program terminated with signal SIGILL, Illegal instruction.
# si_code = ILL_BTCFI  (BTYPE mismatch on indirect branch)
```

!!! warning
    BTI only restricts *indirect* branches into *guarded* pages with valid
    landing pads. A page lacking `PROT_BTI`, a JOP target that happens to be a
    legitimate `BTI c` entry, or code reachable via a *direct* branch is not
    constrained. BTI raises the cost of JOP; it is not a complete CFI solution
    and is strongest when paired with Pointer Authentication.

## Detection

- Inspect ELF notes (`readelf -n`) for the AArch64 BTI feature bit to confirm a
  binary and its libraries are actually built with landing pads.
- A `SIGILL` with `ILL_BTCFI` indicates an indirect branch hit an illegal
  target — a strong signal of an attempted JOP-style hijack at runtime.

## References

- [Arm A64 ISA — BTI: Branch Target Identification](https://developer.arm.com/documentation/ddi0596/2021-03/Base-Instructions/BTI--Branch-Target-Identification-)
- [LWN — arm64: Branch Target Identification support](https://lwn.net/Articles/815116/)
- [Arm — Providing protection for complex software (PAC, BTI, MTE)](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Learn%20the%20Architecture/Providing%20protection%20for%20complex%20software.pdf)
