# AEPIC Leak

> Architecturally read stale data — including SGX enclave secrets — by reading undefined offsets of the local APIC's memory-mapped registers on Sunny-Cove Intel CPUs.

## Mechanism

!!! note
    ÆPIC Leak is the first **architectural** CPU data leak: it returns secret
    data through a normal load, with **no timing side channel** to decode. On
    Sunny-Cove-based Intel cores (Ice Lake, Alder Lake) the local **APIC**
    (Advanced Programmable Interrupt Controller) is exposed via memory-mapped
    I/O. Its 4 KiB register page has many **undefined / reserved offsets**.
    When software reads such an undefined offset, the hardware does not return
    a fixed value — it returns **stale data left in the superqueue**, the
    buffer that shuttles cache lines between the L2 and the last-level cache.
    The invariant: data recently moved between L2 and LLC (loads, stores, and
    crucially data entering or leaving **SGX enclaves**) lingers in the
    superqueue, and reading the undefined APIC MMIO offsets *architecturally*
    surfaces that stale data into a general-purpose register. No
    Flush+Reload, no probing — the bytes are simply there to read.

## Walkthrough

The attacker needs access to the APIC MMIO page, which on affected systems is
reachable by privileged (root / `CPL0`) code or via a malicious OS — the headline
target is SGX, where the OS is untrusted by design.

1. **Map the APIC page** (xAPIC MMIO, physical base `0xFEE00000`):

```c
int fd = open("/dev/mem", O_RDWR | O_SYNC);
volatile uint8_t *apic = mmap(NULL, 0x1000, PROT_READ | PROT_WRITE,
                              MAP_SHARED, fd, 0xFEE00000);
```

2. **Read undefined offsets** to sample stale superqueue bytes:

```c
// Reserved/undefined APIC register offsets return uninitialized
// superqueue data instead of a defined value.
for (int off = 0; off < 0x1000; off += 4) {
    uint32_t v = *(volatile uint32_t *)(apic + off);  // architectural read
    record(off, v);                                   // stale L2<->LLC data
}
```

3. **Reconstruct secrets.** Drive enclave activity (or victim memory traffic),
   repeatedly sample the leaky offsets, and stitch the recovered 4-byte chunks
   into keys/plaintext.

??? example "Expected results (from the paper)"
    ```
    Affected:  Intel Sunny Cove (Ice Lake, Alder Lake)
    CVE:       CVE-2022-21233
    Leak src:  superqueue (L2 <-> LLC transfers), incl. SGX enclave data
    Type:      architectural (no side channel needed)
    Result:    AES-NI, RSA, and SGX attestation keys extracted in seconds
    ```

## Detection

Difficult from inside the leaked context; relies on detecting unexpected
access to APIC MMIO. SGX attestation revocation can flag compromised enclaves.

## Mitigation

Intel microcode updates; **disable xAPIC MMIO / use x2APIC** (MSR-based,
no MMIO page); for SGX, flush superqueue state on enclave transitions and avoid
relying on SGX confidentiality on affected parts. Intel's microcode fix
sanitizes the leaked reads.

## References

- [ÆPIC Leak: Architecturally Leaking Uninitialized Data from the Microarchitecture (USENIX Security 2022)](https://www.usenix.org/conference/usenixsecurity22/presentation/borrello)
- [ÆPIC Leak project page](https://aepicleak.com/)
