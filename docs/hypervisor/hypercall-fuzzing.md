# Hypercall fuzzing (vmcall handler fuzzing)

> Coverage-guided fuzzing of a hypervisor's hypercall / VMCALL(Intel) / VMMCALL(AMD) handler interface to find guest-to-host memory-safety bugs in the privileged call surface.

## Mechanism

!!! note
    A hypercall is the architecturally-defined way for a guest to call *into*
    the hypervisor. On Intel it is the `VMCALL` instruction, on AMD `VMMCALL`;
    Hyper-V abstracts the opcode behind a guest-mapped **hypercall page** so the
    guest just `CALL`s its first byte. Either way the CPU takes a VM-exit and the
    hypervisor dispatches based on a **call code** the guest controls. Per the
    Microsoft TLFS, the guest passes a 64-bit *hypercall input value* in `RCX`:
    bits 15-0 are the **call code**, bit 16 is the **Fast** flag (0 = memory /
    "slow", parameters live at a guest-physical address; 1 = register / "fast"),
    bits 26-17 a variable-header size, bits 43-32 a rep count. For slow calls
    `RDX` holds the input-parameter GPA and `R8` the output GPA; for fast calls
    `RDX`/`R8` (and XMM0-5 for the 112-byte XMM-fast form) carry the parameters
    directly. The result comes back in `RAX` as an `HV_STATUS` code.

    This is exactly the invariant a fuzzer abuses: **the call code and the
    parameter block are fully guest-attacker-controlled**, and the handler runs
    at the highest privilege boundary in the system. If a handler trusts an
    embedded length, GPA, or rep count without validation, a malformed input
    value drives an OOB read/write *in the host*. Fuzzing systematically
    mutates `RCX` plus the parameter block to reach those handlers.

## Walkthrough

Grounded in the Microsoft TLFS hypercall interface and SafeBreach/Guardicore's
hAFL1 (kAFL-based Hyper-V fuzzer).

1. **Speak the ABI.** A guest-side harness establishes the interface the way the
   TLFS prescribes: confirm `Hv#1` via `CPUID 0x40000001`, write the Guest OS ID
   MSR (`HV_X64_MSR_GUEST_OS_ID`, 0x40000000), then program the hypercall page
   GPFN + enable bit into `HV_X64_MSR_HYPERCALL` (0x40000001). A raw input value
   is then assembled, e.g. call code `0x0008` with the Fast bit set:

   ```c
   // memory-based ("slow") hypercall: input/output via GPAs
   uint64_t input_value = (call_code & 0xFFFF);   // Fast=0 => slow
   // RCX = input_value, RDX = input_gpa, R8 = output_gpa, then CALL hv_page
   ```

   The fuzzer's mutation target is `{input_value, *input_gpa}`.

2. **Drive it under a coverage-guided harness.** hAFL1 is a modified **kAFL**:
   the kAFL fuzzer (running below the target) passes test cases to a guest
   user-mode harness **over hypercalls**, which forwards them via **IOCTL** to a
   kernel harness driver (`Harness.sys`). `loader.exe` snapshots the VM state to
   return to after each crash; coverage feedback comes from **Intel-PT**. hAFL1
   targets `vmswitch.sys` (RNDIS over VMBus) and adds structure-awareness with
   libprotobuf-mutator, but the same harness pattern fuzzes the generic
   hypercall dispatcher.

3. **Snapshot + restore loop.** Because a faulting hypercall can corrupt host
   state, the loop is snapshot-based: restore, inject one mutated input, run,
   capture exit/crash, repeat — the kAFL/Nyx model.

4. **Expected output.** Most inputs return a benign `HV_STATUS` in `RAX`
   (e.g. `HV_STATUS_INVALID_HYPERCALL_CODE` for an unknown call code,
   `HV_STATUS_INVALID_HYPERCALL_INPUT` for a bad rep count / reserved bit). A bug
   shows up as a host hang, a hypervisor bugcheck, or an Intel-PT-confirmed new
   path into a handler that then faults — the signal the fuzzer triages.

!!! warning
    Reserved-bit and alignment checks (`HV_STATUS_INVALID_ALIGNMENT`,
    8-byte GPA alignment, no page-crossing parameter lists) reject a large share
    of naive mutations early. A structure-aware mutator that respects the input
    value layout and per-call-code parameter structs reaches handlers far deeper
    than byte-flipping `RCX`.

## Detection

- **From the host/defender side:** abnormal rates of failing `HV_STATUS` codes,
  unusual call-code distributions, or repeated invalid-input returns from one
  partition are strong indicators of a fuzzing or probing guest. Hyper-V/KVM can
  rate-limit or log hypercall failures per VP.
- **Crash telemetry:** snapshot-restore fuzzers produce bursts of host-side
  faults and VM resets; clustered bugchecks tied to a single guest are a tell.
- **Timing:** the snapshot/restore and Intel-PT machinery perturb guest timing,
  observable by an in-guest watcher comparing wall-clock vs. retired-cycle drift.

## Mitigation

- Validate every guest-controlled field of the hypercall input value (call code
  range, Fast flag, variable-header size, rep count/start) *before* touching the
  parameter block, exactly as the TLFS common status codes prescribe.
- Treat input/output GPAs as untrusted: re-validate mapped/readable/writable and
  enforce alignment and no-page-crossing on every access.
- Keep the dispatch table minimal and gate privileged call codes on partition
  privileges; fuzz your own surface (syzkaller for KVM, hAFL1/kAFL/Nyx for
  Hyper-V) before shipping.

## References

- [Hypercall Interface — Microsoft TLFS (Microsoft Learn)](https://learn.microsoft.com/en-us/virtualization/hyper-v-on-windows/tlfs/hypercall-interface)
- [Hypervisor Top Level Functional Specification (MicrosoftDocs/Virtualization-Documentation)](https://github.com/MicrosoftDocs/Virtualization-Documentation/blob/main/tlfs/Hypervisor%20Top%20Level%20Functional%20Specification%20v5.0C.pdf)
- [hAFL1 — Fuzzing Hyper-V and discovering a 0-day (Akamai/Guardicore)](https://www.akamai.com/blog/security/discovering-a-critical-0-day)
- [SB-GC-Labs/hAFL1 (GitHub)](https://github.com/SB-GC-Labs/hAFL1)
- [hAFL2 — The First Open-Source Hypervisor Fuzzer (SafeBreach)](https://www.safebreach.com/resources/hafl2-the-first-open-source-hypervisor-fuzzer/)
