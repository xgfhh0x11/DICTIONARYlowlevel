# Intel CET Indirect Branch Tracking

> Forward-edge CET defense that requires every indirect `CALL`/`JMP` to land on an `ENDBR32`/`ENDBR64` instruction; any other target raises a control-protection (#CP) fault, blocking JOP/COOP entry into the middle of functions.

## Mechanism

!!! note "Why it works"
    Jump-oriented and call-oriented code reuse depend on an indirect branch
    (`CALL reg`/`JMP [mem]`) being redirected to an arbitrary address — typically
    a gadget *inside* a function. Indirect Branch Tracking (IBT) constrains the
    legal set of such targets to instructions the compiler explicitly marked, so
    arbitrary mid-function landing is no longer allowed.

    - The processor runs a small per-mode **tracker state machine** with two
      states, **IDLE** and **WAIT_FOR_ENDBRANCH**. An indirect `CALL` or `JMP`
      moves the tracker to `WAIT_FOR_ENDBRANCH`; the *next* instruction executed
      must be an `ENDBR32` (legacy/compat mode) or `ENDBR64` (64-bit mode). If it
      is, the tracker returns to `IDLE`; if it is anything else, the CPU raises a
      **control-protection (#CP) exception**.
    - `ENDBR32`/`ENDBR64` are chosen from the NOP encoding space, so on CPUs (or
      with IBT disabled) they execute as no-ops — preserving binary compatibility.
      Per `ENDBR64`: when conditions are met it sets `IA32_U_CET.TRACKER = IDLE`
      (CPL=3) or `IA32_S_CET.TRACKER = IDLE` and clears the suppress bit.
    - Enablement is the `ENDBR_EN` control in the `IA32_U_CET` (user) /
      `IA32_S_CET` (supervisor) MSR. A `NO_TRACK_EN` control plus the `3EH`
      **NOTRACK** prefix lets trusted indirect branches (e.g. validated jump
      tables) opt out of the check.
    - Compilers emit the landing pads under `-fcf-protection=branch` (GCC ≥ 9,
      Clang ≥ 14) and record opt-in via the
      `GNU_PROPERTY_X86_FEATURE_1_IBT` ELF note. In the kernel, `objtool`
      enumerates functions never reached by an indirect branch and **"seals"**
      them, overwriting their `endbr` with a `nop4` to shrink the legal target
      set.

    Invariant: *an indirect branch may only enter code at a compiler-blessed
    landing pad.* Gadgets that do not begin with `ENDBR` are unreachable through
    a hijacked indirect transfer.

## Walkthrough

**1. Check CPU/binary support.** IBT shows as a CPU feature (e.g. `ibt` in
`/proc/cpuinfo` on supporting kernels); the binary opts in via the GNU-property
note:

```text
$ readelf -n ./app | grep -a IBT
      Properties: x86 feature: IBT
```

**2. Build with forward-edge protection.**

```text
$ gcc -fcf-protection=branch -c f.c       # emit ENDBR landing pads
$ gcc -fcf-protection=full   -c f.c       # branch + shadow stack (return) together
```

**3. Inspect the landing pads.** Every indirect-call target function starts with an
`endbr64`:

```text
$ objdump -d ./app | grep -A1 '<bar>:'
0000000000001150 <bar>:
    1150:  f3 0f 1e fa            endbr64
```

**4. Watch a JOP attempt fault.** Redirect an indirect `CALL`/`JMP` (e.g. via a
corrupted function pointer or vtable slot) to an address that is *not* an `ENDBR`:
the tracker is in `WAIT_FOR_ENDBRANCH`, the next instruction is not a landing pad,
and the CPU delivers #CP — which Linux reports as a control-protection
`SIGSEGV` instead of executing the gadget.

!!! warning "IBT is coarse-grained"
    IBT proves only that a branch landed on *some* valid `ENDBR`, not that it
    landed on the *correct* one for that call site. Any reachable function entry
    remains a legal target, which is exactly the slack that whole-function reuse
    attacks (COOP, block-oriented programming)
    exploit. Pair IBT with [shadow stack](intel-cet-shadow-stack.md) for the
    backward edge and [FineIBT](fineibt.md) for type-checked forward edges.

## Mitigation

(*Residual risk.*) Because every function prologue is a legal landing pad, IBT
permits **call-site-confused** reuse: jumping to the start of any address-taken
function, or chaining whole virtual functions whose entries already carry `ENDBR`.
The counterfeit-object
and COOP families operate entirely within IBT's allowed target set. FineIBT adds a
per-call-site type hash check at the landing pad to narrow that set.

## References

- LWN.net. *Indirect branch tracking for Intel CPUs.* —
  <https://lwn.net/Articles/889475/>
- felixcloutier (Intel SDM mirror). *ENDBR64 — Terminate an Indirect Branch in
  64-bit Mode.* — <https://www.felixcloutier.com/x86/endbr64>
- Intel. *Indirect Branch Tracking — 12th Gen Intel Core Processors Datasheet.* —
  <https://edc.intel.com/content/www/us/en/design/ipla/software-development-platforms/client/platforms/alder-lake-desktop/12th-generation-intel-core-processors-datasheet-volume-1-of-2/006/indirect-branch-tracking/>
