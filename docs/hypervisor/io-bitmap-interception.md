# IO bitmap interception (port I/O trapping)

> Trapping guest `IN`/`OUT` port I/O on a per-port basis using the VMCS I/O bitmaps (fields `0x2000`/`0x2002`), producing an I/O-instruction VM-exit (basic exit reason 30) the hypervisor can inspect or emulate.

## Mechanism

!!! note
    A VMX hypervisor controls port I/O with two primary processor-based
    VM-execution controls. **Unconditional I/O exiting** makes *every* `IN`/`OUT`
    exit. **Use I/O bitmaps** instead consults two 4 KB bitmaps — **I/O bitmap A**
    covering ports `0x0000–0x7FFF` and **I/O bitmap B** covering `0x8000–0xFFFF`.
    A set bit means "exit on access to this port." Their guest-physical addresses
    live in VMCS 64-bit control fields **`0x2000` (`IO_BITMAP_A`)** and
    **`0x2002` (`IO_BITMAP_B`)**. When a trapped port is touched, the CPU delivers
    an **I/O instruction VM-exit, basic exit reason 30**, with an exit
    qualification describing the access. This lets a monitor watch specific
    device ports (or emulate a virtual device) while leaving untrapped ports to
    run natively.

The invariant: the bitmap is consulted *before* the instruction's effect, so the
host sees the I/O attempt with full operand context and can allow, deny, modify, or
emulate it.

## Walkthrough

VMCS setup and handler flow (Intel SDM Vol. 3C, "I/O bitmaps" / "Exit qualification
for I/O instructions"; OSDev VMX notes):

1. **Choose the control.** Set *use I/O bitmaps* in the primary processor-based
   controls (and leave *unconditional I/O exiting* clear so only bitmapped ports
   trap). Program:

   ```text
   VMCS 0x2000  IO_BITMAP_A_ADDRESS = phys(bitmapA)   // ports 0x0000-0x7FFF
   VMCS 0x2002  IO_BITMAP_B_ADDRESS = phys(bitmapB)   // ports 0x8000-0xFFFF
   ```

2. **Mark ports.** To trap, e.g., the legacy COM1 data port `0x3F8`, set its bit in
   bitmap A:

   ```text
   port = 0x3F8 (< 0x8000 -> bitmap A)
   bitmapA[port >> 3] |= 1 << (port & 7);
   ```

3. **Handle exit reason 30.** The exit qualification encodes direction (in/out),
   size (1/2/4 bytes), string vs. immediate, REP prefix, and the port number:

   ```c
   case EXIT_REASON_IO_INSTRUCTION: { // 30
       uint64_t q = vmread(EXIT_QUALIFICATION);
       unsigned size  =  (q & 0x7) + 1;      // bits 0-2: access size - 1
       bool     is_in =  (q >> 3) & 1;       // bit 3: 1 = IN, 0 = OUT
       bool     str   =  (q >> 4) & 1;       // bit 4: string instruction
       bool     rep   =  (q >> 5) & 1;       // bit 5: REP prefixed
       uint16_t port  =  (q >> 16) & 0xFFFF; // bits 16-31: port number
       // inspect / emulate, then advance guest RIP past the IN/OUT
   }
   ```

   !!! warning
       The CPU does not perform the I/O for you on a bitmap exit — the handler must
       emulate the access (read/write the real port or a virtual device model) and
       advance guest RIP by the instruction length, or the guest re-faults forever.

Expected observable: only accesses to bitmapped ports generate exit reason 30;
others execute natively with no exit.

## Detection

- Trapped ports run slower (a VM-exit per access). A guest timing `in`/`out` to a
  suspected-trapped port versus a known-untrapped port can see the difference,
  though many real platforms already trap legacy ports under any hypervisor.

## Mitigation

- For low overhead, trap the minimum port set; leave hot ports untrapped where the
  monitor doesn't need them.
- Most modern device monitoring uses MMIO + [EPT violations](ept-violation-handling.md)
  rather than legacy PIO, so I/O-bitmap trapping is mostly for legacy/virtual
  devices.

## References

- VMX — OSDev Wiki (I/O bitmaps, processor-based controls, exit reasons) — <https://wiki.osdev.org/VMX>
- VMCS field encodings (wbenny gist): `0x2000` IO_BITMAP_A, `0x2002` IO_BITMAP_B — <https://gist.github.com/wbenny/d0fdb53425de2641e207b8c4ef672cbc>
