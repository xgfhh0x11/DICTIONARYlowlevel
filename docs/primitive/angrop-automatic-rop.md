# angrop automatic ROP

> Use angrop — an angr-based ROP-chain builder — to discover gadgets via symbolic execution and synthesize register-setting / memory-writing / function-call chains automatically.

## Mechanism

!!! note
    angrop is built on angr's symbolic execution engine. Instead of pattern-matching
    gadgets by opcode, it `find_gadgets()` enumerates candidate gadgets and **symbolically
    models each gadget's effect** (which registers/memory it sets, its stack delta,
    side effects). To satisfy a goal like "set rdi=X, rsi=Y, then call f", angrop searches
    the modelled gadget graph and uses the constraint solver to pick gadgets and stack
    values that compose to the requested machine state. Because the reasoning is symbolic
    and architecture-agnostic, the same engine builds chains for x86/x64, ARM/AArch64, MIPS,
    and RISC-V without per-arch gadget rules.

## Walkthrough

```python
import angr, angrop

proj = angr.Project("./target", auto_load_libs=False)
rop  = proj.analyses.ROP()
rop.find_gadgets()            # symbolic gadget discovery (cache with find_gadgets_single_threaded for debugging)

# set registers
chain = rop.set_regs(rax=0x3b, rdi=0)
print(chain.payload_str())    # raw bytes
chain.print_payload_code()    # python source for the chain

# write data into memory, then call a function
chain2 = rop.write_to_mem(0x61b000, b"/bin/sh\x00")
chain3 = rop.func_call("system", [0x61b000])
```

Typical flow:

1. `find_gadgets()` once (expensive; results are cached on the analysis object).
2. Compose goals with `set_regs(...)`, `write_to_mem(...)`, `func_call(...)`, or
   `add_to_mem(...)`; angrop returns a `RopChain` you can concatenate.
3. Emit with `payload_str()` (bytes) or `print_payload_code()` (pwntools-ready source).

!!! warning
    Gadget discovery is slow on large binaries and may miss gadgets that span basic-block
    boundaries or require unusual stack pivots; the README notes gadgets are classified by
    whether they are "self-contained." Verify the produced chain against the real binary —
    symbolic side effects (flags, clobbered regs) can break assumptions.

## Detection

- Not an in-target technique; this is offensive tooling. Defensive interest is in the
  resulting ROP chains, caught by shadow stacks (CET), CFI, and ASLR.

## Mitigation

- CET shadow stack / IBT, fine-grained CFI, and strong ASLR raise the bar for any chain
  angrop produces.

## References

- [angr/angrop — GitHub](https://github.com/angr/angrop)
