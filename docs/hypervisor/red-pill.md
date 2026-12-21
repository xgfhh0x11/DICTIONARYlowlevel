# Red Pill (SIDT/SGDT descriptor-table detection)

> Joanna Rutkowska's 2004 Red Pill: the unprivileged `SIDT` instruction stores the IDTR base into guest memory; under a VMM the guest's IDTR is relocated, so an anomalously high base address reveals virtualization.

## Mechanism

!!! note
    `SIDT` (Store Interrupt Descriptor Table Register) writes the 10-byte IDTR
    (2-byte limit + linear base) to a memory operand. Like `SGDT` and `SLDT`,
    it is **not privileged** — it runs in ring 3 and raises no exception, so on
    classic (non-VT-x) virtualization the VMM cannot intercept it. There is only
    one physical IDTR per CPU, but a host and one or more guests run
    concurrently; the VMM must relocate each guest's IDT to a non-conflicting
    linear address so the guest does not collide with the host's. Because the
    guest can read the *relocated* base directly via SIDT, an IDTR base that
    sits in the unusually high range used by VMM relocation (rather than the
    typical OS range) is a reliable "I am virtualized" signal. The technique
    *observes* the isolation boundary: a register the VMM cannot hide leaks the
    fact that the descriptor table was moved.

## Walkthrough

1. Rutkowska's original Red Pill encodes SIDT inline and inspects the high byte
   of the stored base:

   ```c
   int swallow_redpill () {
     unsigned char m[2+4], rpill[] = "\x0f\x01\x0d\x00\x00\x00\x00\xc3";
     *((unsigned*)&rpill[3]) = (unsigned)m;   /* patch SIDT operand -> m */
     ((void(*)())&rpill)();                    /* SIDT m ; RET           */
     return (m[5] > 0xd0) ? 1 : 0;             /* high byte of IDT base  */
   }
   ```

   The opcode bytes `0F 01 0D <addr>` are `SIDT [addr]`; `m[2..5]` hold the
   32-bit IDT base. Observed relocations: VMware Workstation relocated the IDT
   near `0xffXXXXXX`, Virtual PC near `0xe8XXXXXX` — both above the `0xd0`
   high-byte threshold a bare-metal Windows IDT did not reach.

2. Equivalent idiom in assembly:

   ```asm
   sidt    [m]            ; store IDTR (limit+base) to m
   mov     al, [m+5]      ; high byte of 32-bit IDT base
   cmp     al, 0d0h
   ja      under_vmm
   ```

!!! warning
    The fixed `0xd0` threshold is a 2004 heuristic tied to specific products
    and 32-bit address layouts; it is not portable to 64-bit hosts, SMP (each
    CPU has its own IDTR, so results vary by core), or modern hypervisors that
    no longer relocate the IDT to a distinctive range. Treat Red Pill as a
    classic illustration, not a robust modern detector.

## Detection

How a defender / sandbox notices the guest probing:

- **Descriptor-table exiting:** VT-x/AMD-V can trap `SIDT`/`SGDT`/`SLDT`/`STR`
  (descriptor-table exiting). A guest executing these in ring 3, especially
  followed by a compare on the high address byte, is a strong Red-Pill probe
  signature the VMM can log. See `descriptor-table-exiting`.
- Pair with other anti-VM heuristics (timing, CPUID leaves) to flag
  sandbox-aware samples.

## Mitigation

How a hypervisor defeats the detection:

- **Descriptor-table exiting + spoofing:** enable the
  "descriptor-table exiting" VM-exit control and, on SIDT/SGDT, return an IDTR
  base in a plausible bare-metal range instead of the relocated one. See
  `descriptor-table-exiting` and `stealth-vt-x-hypervisor-anti-detection`.
- **Hardware virtualization layout:** modern VT-x/AMD-V keeps guest descriptor
  state in the VMCS/VMCB so the guest sees its *own* IDTR base — there is no
  conflicting relocation to leak, neutralizing the classic Red Pill without any
  trap.

!!! warning
    Trapping every SIDT/SGDT has a performance cost and the trap itself can
    introduce timing artifacts; stealth requires consistency across SIDT, SGDT,
    CPUID and timing so the spoofed values agree.

## References

- [Joanna Rutkowska — Red Pill (2004), rootkovska.github.io mirror](https://github.com/rootkovska/rootkovska.github.io/blob/master/papers/2004/redpill.md)
- [invisiblethings.org — Red Pill (ouah.org mirror)](http://www.ouah.org/Red_%20Pill.html)
