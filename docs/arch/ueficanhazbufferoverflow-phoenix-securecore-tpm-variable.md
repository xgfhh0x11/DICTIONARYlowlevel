# UEFIcanhazbufferoverflow: Phoenix SecureCore TPM variable overflow (CVE-2024-0762)

> Phoenix SecureCore reads the `TCG2_CONFIGURATION` UEFI variable into a fixed-size stack buffer using a GetVariable size that is not re-validated, overflowing the buffer and enabling firmware-level code execution.

## Mechanism

!!! note "The invariant"
    The two-call `GetVariable` idiom is standard: call once with a small buffer to
    learn the size (the service returns `EFI_BUFFER_TOO_SMALL` and the required
    `DataSize`), allocate that size, then call again. The safety invariant is:
    *the destination buffer must be at least the `DataSize` you pass on the second
    call.* In the Phoenix SecureCore TPM-configuration code (module GUID
    `E6A7A1CE-5881-4B49-80BE-69C91811685C`), the second `GetVariable` for
    `TCG2_CONFIGURATION` reuses the **same small fixed buffer** while passing a
    `DataSize` that came back larger — "two calls to GetVariable with the same
    DataSize, without adequate checks in between." Because UEFI variables are
    attacker-influenceable (a local attacker can set the variable), `DataSize`
    exceeds the buffer and the copy overflows the stack. CWE-120: classic
    insufficient bounds check on a copy into a fixed-size buffer.

## Walkthrough

Public Eclypsium disclosure — representative vulnerable pattern:

```c
char buffer[8];                       // fixed-size stack buffer
EVar = GetVariable("TCG2_CONFIGURATION", &guid, NULL, &data_size, buffer);
if (EVar == EFI_BUFFER_TOO_SMALL) {   // data_size now > 8
    EVar = GetVariable("TCG2_CONFIGURATION", &guid, NULL, &data_size, buffer);
    // second call reuses the 8-byte buffer with the larger data_size
    // -> stack buffer overflow when the variable is > 8 bytes
}
```

Conceptual trigger: a local attacker sets the `TCG2_CONFIGURATION` variable to a
size larger than the fixed buffer, then triggers the code path (e.g. a reboot
through firmware setup), overflowing the stack inside firmware and gaining code
execution at the firmware/SMM level — usable for persistence akin to a UEFI
bootkit.

!!! warning
    Defensive/educational; build only on the public Eclypsium advisory. Affected:
    Phoenix SecureCore across many Intel families (Alder/Coffee/Comet/Ice/Jasper/
    Kaby/Meteor/Raptor/Rocket/Tiger Lake); CVSS 7.5; patched by Phoenix 2024-05-14.

## Detection

- Inventory firmware for the affected Phoenix SecureCore module GUID / versions;
  apply vendor advisories (Lenovo/Dell/HP/Acer shipped updates).
- Firmware integrity / measured boot can detect a resulting implant.

## Mitigation

- Apply the Phoenix/OEM firmware update (re-validates the buffer size before the
  second GetVariable).
- General fix: never reuse an undersized buffer across the two-call GetVariable
  idiom; re-check `DataSize` against the allocation before copying.

## References

- [Eclypsium — UEFIcanhazbufferoverflow (CVE-2024-0762)](https://eclypsium.com/blog/ueficanhazbufferoverflow-widespread-impact-from-vulnerability-in-popular-pc-and-server-firmware/)
- [BleepingComputer — Phoenix UEFI vulnerability impacts hundreds of Intel PC models](https://www.bleepingcomputer.com/news/security/phoenix-uefi-vulnerability-impacts-hundreds-of-intel-pc-models/)
