# Attacking Titan M with Only One Byte (CVE-2022-20233)

> A single-byte out-of-bounds write in the Titan M Keymaster handler, found by emulated fuzzing, is escalated to full code execution and extraction of StrongBox-protected keys.

## Mechanism

!!! note
    The Titan M is the dedicated security chip Google ships in Pixel phones
    (since the Pixel 3). It runs a lightweight, task-based embedded OS derived
    from the open-source Chrome EC framework, with a static memory layout (no
    heap in the classic sense) and an MPU that forbids simultaneous write+execute
    permissions. The Application Processor (AP) talks to it over an SPI mailbox,
    sending serialized command requests (Keymaster, Weaver, attestation, etc.).

    CVE-2022-20233 is an out-of-bounds **write of a single byte** in the
    Keymaster `ImportKey` request handler. While parsing the list of
    `KeyParameter` tags, the handler looks for the `DIGEST` tag (`0x20005`).
    When found, it takes the attached integer value and — after some checks
    but **without a proper upper-bound check** — uses it as an offset into a
    stack buffer, writing the constant `1` there with a `strb` instruction.
    The trust boundary crossed is AP-to-chip: an attacker who controls a
    Keymaster request (i.e. code on the Android side) reaches across the SPI
    mailbox to corrupt the security chip's memory. Because the offset is
    attacker-influenced, the single write byte can land outside the intended
    buffer.

    Why one byte is enough: on a static-layout device with no ASLR, a known
    target address is reliably reachable. The constraint that "the least
    significant byte can only be 0x0, 0x2 or 0x4" still leaves enough freedom
    to clobber a chosen pointer field. The researchers used the primitive to
    rewrite a request-buffer pointer in a global structure, converting a
    1-byte write into a controlled large overwrite, then into ROP and code
    execution.

## Walkthrough

The bug was discovered with **emulation-based fuzzing**: AFL++ in Unicorn
mode, emulating Keymaster tasks individually and generating protobuf-shaped
messages with libprotobuf-mutator. The crash surfaced as a Unicorn
`UC_ERR_WRITE_UNMAPPED` while handling an `ImportKey` request — the firmware
tried to write one byte into unmapped memory.

Conceptually, the vulnerable parse loop does:

```c
// pseudo-code reconstructed from the writeup
for (each KeyParameter p in params) {
    if (p.tag == 0x20005 /* DIGEST */) {
        // checks omitted: no proper upper bound on p.integer
        stack_buffer[p.integer] = 1;   // strb -> 1-byte OOB write
    }
}
```

Exploitation chain described by Quarkslab:

1. **Redirect the SPI request-buffer pointer.** Writing `0x01` at offset
   `0x1e21d` alters the Keymaster SPI data structure so the incoming request
   buffer address changes (reported as moving from `0x192c8` to `0x101c8`).
   Now subsequent request bytes overwrite adjacent memory rather than the
   intended buffer.
2. **Stage a payload.** A 556-byte payload carries a valid code address that
   gains control when a stack frame is unwound (an idle task's saved return
   pointer is overwritten).
3. **Stack pivot via ROP.** A gadget of the form
   `sub sp, #0x20; mov r4, r0; ldr r3,[r0]; add.w r5,r4,#0x70; ldr r3,[r3,#8]; blx r3`
   is used to "climb" the stack into fully controlled memory.
4. **Hijack a command handler.** The `DestroyAttestationIds` command handler
   address is replaced, and a trampoline gadget pivots execution into the
   final ROP chain.
5. **Build a read primitive.** The chain calls `memcpy` with attacker-chosen
   arguments, copying target memory into the Keymaster SPI response buffer so
   it can be read back by the AP.

With code execution the researchers exfiltrated StrongBox-protected
cryptographic keys (e.g. by driving `BeginOperation` then dumping memory),
boot ROM contents, and the Root of Trust passed from the bootloader. They
demonstrated impact by extracting an AES key from a test app and decrypting
data offline.

??? example "Tooling used"
    - `nosclient` — Quarkslab's open-source client for sending arbitrary
      commands to the Titan M over the SPI interface.
    - UART console access via a SuzyQable debug cable (or soldered wires) to
      read chip logs and confirm exploitation.

!!! warning
    Authorized research / CTF / defensive use only. The chain depends on the
    static, ASLR-free layout of a specific firmware version; the offsets and
    gadget above are from the cited writeup and are version-specific.

## Mitigation

Google patched CVE-2022-20233 (rated **Critical**) in the **June 2022 Pixel
Security Update**. For the specific key-exfiltration risk, apps can call
`setUserAuthenticationRequired(true)` on StrongBox keys so that
biometric/PIN authentication is required before the key can be used.

## References

- [Attacking Titan M with Only One Byte — Quarkslab's blog](https://blog.quarkslab.com/attacking-titan-m-with-only-one-byte.html)
- [Critical Vulnerability in Google's Titan M Chip Earns Researchers $75,000 — SecurityWeek](https://www.securityweek.com/critical-vulnerability-googles-titan-m-chip-earns-researchers-75000/)
