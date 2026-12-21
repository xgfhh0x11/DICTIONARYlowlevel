# SMM callout (calling outside SMRAM)

> An SMI handler that calls a function or dereferences a pointer located *outside*
> SMRAM lets ring-0 software pre-place attacker code at that address, hijacking
> the privileged SMM call and escalating to ring -2.

## Mechanism

!!! note "SMM trusting memory the OS can rewrite"
    SMM code and its protocols/services live in SMRAM, which the OS cannot touch.
    A *callout* is the most basic SMM bug class: an SMI handler reaches out to a
    pointer or service that resides **outside** SMRAM — classically the UEFI
    runtime/boot services table (`gRT`/`gBS`) or a `GetVariable`/`SmmGetVariable`
    call — to do part of its work.

    Because that target lives in OS-accessible memory, an attacker with ring 0
    overwrites the physical pages backing the called function *before* triggering
    the SMI. When SMM dereferences the (now attacker-controlled) pointer, it
    executes attacker code with SMM privilege. The broken invariant: *"every
    function/pointer an SMI handler uses lives in trusted SMRAM."* The result is
    a ring 0 -> ring -2 escalation, beneath the OS and Secure Boot.

A canonical example: an SWSMI handler dereferencing `gRT` to call `GetVariable`,
which sits outside SMRAM (documented across Binarly, Eclypsium, and Cr4sh
research). The fix is to use the SMM-resident `EfiSmmVariableProtocol`
(`SmmGetVariable`/`SmmSetVariable`) instead of the runtime-services copy.

## Walkthrough

Defensive illustration (conceptual; do not weaponize):

```text
1. Reverse the SMM driver; find an SMI handler that calls through gRT/gBS or a
   pointer table located outside SMRAM (e.g. gRT->GetVariable).
2. From ring 0, remap/overwrite the physical page holding that function or
   table entry with a stub.
3. Trigger the SMI (e.g. write the handler's SW SMI value to I/O port 0xB2).
4. SMM dereferences the outside-SMRAM pointer and runs the attacker stub in SMM.
```

Expected result on a vulnerable handler: code execution in SMM; on a fixed
handler all calls resolve to SMRAM-resident SMM protocols.

## Detection

- Static analysis (CHIPSEC, efiXplorer) flagging SMI handlers that reference
  `gRT`/`gBS` or non-SMRAM addresses.
- SMRAM integrity measurement / firmware attestation.

## Mitigation

- Replace runtime/boot-service calls inside SMI handlers with SMM-resident
  protocols (`EfiSmmVariableProtocol`); apply vendor firmware updates.
- Lock SMRAM and SMRR so even a hijack cannot easily persist (see
  [SMRAM not locked](smram-not-locked.md), [SMRR misconfiguration](smrr-misconfiguration.md)).
- Related: [SMM callout class (Binarly)](binarly-smm-callout-class.md),
  [RingHopper SMM arbitrary code execution](ringhopper-smm-arbitrary-code-execution.md).

## References

- [SMM Callout Vulnerabilities in UEFI — Eclypsium](https://eclypsium.com/blog/smm-callout-vulnerabilities-in-uefi/)
- [Exploiting SMM callout vulnerabilities in Lenovo firmware — Cr4sh](http://blog.cr4.sh/2016/02/exploiting-smm-callout-vulnerabilities.html)
- [BRLY-2021-004 SMM callout in HP firmware — Binarly](https://www.binarly.io/advisories/brly-2021-004)
