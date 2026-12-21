# ThinkPwn SMM privilege escalation (SystemSmmRuntimeRt)

> An SMI handler in the SystemSmmRuntimeRt UEFI driver calls a function pointer read from the attacker-controlled communication buffer, yielding arbitrary System Management Mode (ring -2) code execution.

## Mechanism

!!! note "The invariant"
    An SMI handler runs at ring -2 and must treat every byte of the
    communication buffer as hostile. The intended invariant: *no control-flow
    target inside the handler may be derived from non-SMM-supplied data without
    validation.* The `SystemSmmRuntimeRt` driver (GUID
    `7C79AC8C-5E6C-4E3D-BA6F-C260EE7C172E`) violates this. It reads a pointer out
    of the CommBuffer and then *calls through it* — a function pointer chosen by
    the caller. Because the call happens in SMM, the attacker's code executes at
    ring -2. The root cause is that Lenovo (and others) copy-pasted vulnerable
    Intel 8-series reference code; Intel had fixed it in EDK2 by mid-2014, but the
    flawed version persisted across many vendors — hence "industry-wide 0day."

## Walkthrough

From the public Cr4sh (Dmytro Oleksiuk) disclosure — the vulnerable pattern:

```c
// CommunicationBuffer is attacker-controlled
v3 = *(VOID **)(CommunicationBuffer + 0x20);     // pointer from caller
...
// indirect call through caller-controlled function table:
(*(v3 + 0x8))(*(VOID **)v3, &dword_AD002290, CommunicationBuffer + 0x18);
```

`v3` is read straight out of the CommBuffer, and the code calls the function at
`v3 + 0x8`. By placing a fake structure in normal RAM and pointing `v3` at it,
the attacker controls the call target.

Public PoC usage (the exploit ships as a UEFI app and runs from the UEFI shell):

```text
FS1:\> ThinkPwn.efi
```

The repo also includes a scanner that parses arbitrary firmware images and flags
SMM drivers containing the same vulnerable call pattern. Impact: disable flash
write protection, implant firmware, disable Secure Boot, and bypass Windows VSM
(Credential Guard).

!!! warning
    Defensive/educational; use the public, long-patched advisory and PoC only.
    The reusable lesson is "never call through a CommBuffer-derived pointer."

## Detection

- Scan SMM drivers for indirect calls whose target is loaded from the
  CommBuffer / EFI_SMM_COMMUNICATE_HEADER.Data (efiXplorer, the ThinkPwn scanner).
- Look for the `SystemSmmRuntimeRt` GUID and the call-through-CommBuffer pattern.

## Mitigation

- Apply vendor firmware updates; never derive a call target from non-SMM input.
- Validate all CommBuffer pointers (`SmmIsBufferOutsideSmmValid`) and lock SMRAM
  (`smram-not-locked.md`), SMRR (`smrr-misconfiguration.md`).

## References

- [Cr4sh/ThinkPwn — README and PoC](https://github.com/Cr4sh/ThinkPwn/blob/master/README.TXT)
- [Lenovo ThinkPad SMM Arbitrary Code Execution — Exploit-DB 40040](https://www.exploit-db.com/exploits/40040)
