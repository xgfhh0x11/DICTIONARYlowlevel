# VMCS (Virtual Machine Control Structure) manipulation

> Reading and writing fields of the Intel VT-x VMCS via VMREAD/VMWRITE to configure or tamper with a vCPU's guest-state, host-state, and control areas — the foundational primitive a VMM (or an attacker with VMX-root code execution) uses to define, and potentially weaken, the guest/host isolation boundary.

## Mechanism

!!! note
    The VMCS is a per-vCPU, 4 KB, processor-managed structure that holds the entire
    virtualization context: the **guest-state area** (loaded on VM-entry, saved on
    VM-exit), the **host-state area** (loaded on VM-exit), the **VM-execution
    control** fields (what causes exits — exception bitmap, CR shadows, MSR/IO
    bitmaps, EPT pointer), and the **VM-entry/VM-exit control** fields. Software
    never `mov`s into it directly; it uses `VMPTRLD` to make a VMCS current and
    `VMREAD`/`VMWRITE` with architectural field encodings (Intel SDM Vol. 3,
    field-encoding appendix) to access fields. The isolation invariant is that
    *only* trusted VMX-root code edits the VMCS, and that the values it writes
    keep the guest confined (correct host RIP/CR3/stack on exit, exits enabled for
    sensitive operations). **Bug class:** if an attacker reaches VMX-root execution
    (e.g. via a hypervisor memory-corruption bug) they can VMWRITE a malicious
    host-state RIP/CR3 or disable exit controls — turning a host bug into full
    control of the isolation boundary. Nested-virtualization emulation that lets a
    guest hypervisor's VMWRITEs reach real fields is the same risk one level up.

Basis for [VMCS shadowing](vmcs-shadowing.md) and
[VMCS multiplexing for nesting](vmcs-multiplexing-for-nesting.md); the AMD analogue
is [VMCB manipulation](vmcb-manipulation.md).

## Walkthrough

Illustrative VMX-root field access (conceptual, from the Intel SDM and felixcloutier
instruction pages):

```asm
; make a VMCS current, then read/write fields by encoding
vmptrld [vmcs_phys]          ; load current VMCS
mov     rax, 0x6C16          ; HOST_RIP encoding
vmread  rbx, rax             ; rbx <- host RIP that runs after VM-exit
mov     rdx, vmexit_handler  ; (a VMM legitimately sets this here)
vmwrite rax, rdx             ; HOST_RIP <- handler
```

Expected: on the next VM-exit the CPU loads HOST_RIP/HOST_RSP/HOST_CR3 from the
host-state area. A VMM sets these to its trusted dispatch; a write of a wrong value
would redirect post-exit host execution.

!!! warning
    Editing the VMCS requires VMX-root (ring-0 host / VMM) privilege. This entry is
    conceptual; it does not provide a hypervisor exploit chain to reach VMX-root.

## Detection

- Hypervisor self-integrity: hash/audit the controls that must stay set (exit
  bitmaps, EPT pointer, MSR/IO bitmaps) and the host-state area each VM-entry.
- For nested setups, log unexpected VMREAD/VMWRITE exit patterns from L1.

## Mitigation

- Keep VMX-root code minimal and memory-safe; the VMCS is only as safe as the code
  allowed to VMWRITE it.
- Use hardware features (e.g. [VMCS shadowing](vmcs-shadowing.md) bitmaps) to limit
  which fields a nested guest can touch directly.
- Validate every field a nested-VMX implementation copies from a guest VMCS12
  before it reaches a real VMCS.

## References

- [felixcloutier: VMWRITE — Write Field to Virtual-Machine Control Structure](https://www.felixcloutier.com/x86/vmwrite)
- [felixcloutier: VMREAD — Read Field from Virtual-Machine Control Structure](https://www.felixcloutier.com/x86/vmread)
