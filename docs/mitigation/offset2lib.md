# offset2lib

> An ASLR weakness in 64-bit Linux: when the executable is PIE-compiled it is mapped adjacent to the shared libraries in the same mmap region, so leaking one address in the executable reveals libc through a fixed offset — the "offset2lib".

## Mechanism

!!! note
    On 64-bit Linux, a **PIE** (Position Independent Executable) is loaded by the
    dynamic loader into the **same mmap area** as the shared libraries, packed
    right next to libc. The randomization between the executable and the
    libraries therefore shares entropy: the *distance* between any executable
    address and the corresponding libc address is **constant across runs**, even
    with full ASLR enabled. Marco-Gisbert and Ripoll named this constant the
    **offset2lib**. Consequence: leaking a single address that belongs to the
    application (or de-randomizing the executable by brute force) lets the
    attacker compute every other mmapped region — libraries, mapped files — by
    adding a fixed offset, without independently defeating their randomization.

The weakness chains through three otherwise-strong defenses at once: NX, ASLR,
and the stack-smashing protector (SSP). The original work demonstrated a full
bypass of all three in under one second against a vulnerable PIE server.

## Walkthrough

The published proof-of-concept (a forking server) de-randomizes the executable
byte-by-byte, exploiting that a `fork()`ed child keeps the parent's address
space layout, so each guess can be tested without re-randomizing.

```text
1. Leak / brute-force ONE address inside the PIE executable.
2. base_exec  = leaked_addr - known_offset_within_executable
3. base_libc  = base_exec   + offset2lib        # the fixed distance
4. Build a ret2libc / ROP chain at base_libc (e.g. system("/bin/sh")).
```

!!! warning
    The brute force is feasible because a forking server re-spawns children with
    the **same** layout as the parent: a wrong guess crashes the child, a right
    guess does not, so the attacker learns one bit/byte per probe instead of
    fighting the full ASLR entropy. This is the same property exploited by
    [ASLR brute force](aslr-brute-force.md).

??? example "Why the offset is constant"
    Because the loader places the executable and libraries contiguously, the
    relative layout is fixed at link/load time. There is "less entropy distance
    from the executable to the heap/libraries than the absolute entropy of the
    executable," so compromising the executable region effectively compromises
    the library region for free. The fix is to randomize the executable
    independently of the mmap/library base (the direction taken by ASLR-NG and
    later kernel changes).

## Mitigation

- Map the PIE executable in a **separate randomized region** from the libraries,
  so no fixed offset2lib exists (ASLR-NG / improved kernel ASLR).
- Pair [ASLR](address-space-layout-randomization.md) with
  [PIE](position-independent-executable.md) done correctly; PIE alone does not
  help if the executable and libc share entropy.
- Defeat the forking-server brute force by re-randomizing on `fork`/respawn and
  rate-limiting crashes.

## References

- [offset2lib: bypassing full ASLR on 64bit Linux (cybersecurity.upv.es)](https://cybersecurity.upv.es/attacks/offset2lib/offset2lib.html)
- [Offset2lib — exploit-db 35472](https://www.exploit-db.com/exploits/35472)
- [Address Space Layout Randomization Next Generation (Marco-Gisbert & Ripoll, MDPI Applied Sciences 2019)](https://www.mdpi.com/2076-3417/9/14/2928)
