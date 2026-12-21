# Page Protection Layer (PPL) bypass via debug registers

> Abusing undocumented CPU/SoC MMIO debug registers to write into PPL-protected physical memory, defeating Apple's hardware page-protection boundary (Operation Triangulation, CVE-2023-38606).

## Mechanism

!!! note
    Apple's **Page Protection Layer (PPL)** is a hardware-assisted boundary that
    sits *above* the kernel: even with kernel read/write, an attacker cannot
    directly modify page tables, code-signing state, or other PPL-owned pages,
    because the MMU and a small trusted PPL monitor gate every write to those
    physical regions. The invariant PPL enforces is *"only PPL code, running in
    its own protected execution mode, may mutate protected physical pages."*

    The bypass works because a **separate, undocumented hardware path** exists
    that can write to arbitrary physical addresses *without* going through the
    normal MMU-checked store path. On affected Apple A12–A16 SoCs, a block of
    MMIO registers (associated with the GPU coprocessor and not described in the
    DeviceTree) accepts a `{destination physical address, data, integrity hash}`
    tuple and performs the write directly. Because PPL only protects against
    *normal CPU stores*, this side door crosses the boundary it was never told
    to defend. This is a class of bug where a **second writer to physical
    memory** invalidates an access-control invariant that assumed a single,
    mediated write path.

## Walkthrough

High-level, from Kaspersky's public Securelist disclosure of CVE-2023-38606. The
attacker already has a kernel read/write primitive but is blocked by PPL from
patching protected pages.

??? example "Conceptual register interaction (not real offsets)"
    ```
    # Undocumented MMIO blocks (public, from the writeup):
    #   0x206040000  -> init / coprocessor enable
    #   0x206140000  -> control / enable-disable of the write feature
    #   0x206150000  -> data submission registers

    enable_feature(0x206040000)          # unhalt / arm the hardware path
    for chunk in payload_blocks:         # data submitted in fixed-size blocks
        h = ecc_hash(chunk)              # custom Hamming/ECC over the block
        submit(dst_phys, chunk, h)       # write tuple to data registers
    disable_feature(0x206140000)         # tear down, restore state
    ```

- The feature requires a correct **integrity hash** (a custom Hamming/ECC code over
  each data block) alongside the destination physical address — likely an
  anti-corruption check for a debug/test feature, not a security control.
- Using this path, the chain patches **PPL-protected page-table entries**, which a
  normal kernel store would have been rejected for. This converts a kernel R/W
  into a full bypass of the hardware page-protection layer.
- In Operation Triangulation this was one link in a zero-click iMessage chain;
  the PPL bypass gave the implant the ability to neutralize remaining memory
  protections and persist.

## Detection

- **GPU/coprocessor panics:** the writeup notes that touching these registers can
  trigger coprocessor faults (e.g. "GFX SERROR Exception"). Unexpected GPU SERROR
  or coprocessor panic strings in panic logs are a forensic signal.
- **Crash/panic log review:** for managed fleets, collect and inspect kernel
  panic logs for GPU exceptions correlated with suspicious process activity
  (e.g. `IMAgent`, headless Safari renders) around the same timeframe.
- **iOS forensic timelining:** Operation Triangulation artifacts were surfaced via
  `Shutdown.log`, `timeline` of process spawns, and network IoCs published by
  Kaspersky — the PPL bypass itself is silent, so detection relies on the
  surrounding chain and panic-log residue.
- **Keep devices updated** so telemetry reflects patched behavior; an unpatched
  device exercising this path is the underlying exposure.

## Mitigation

!!! warning
    This was a *hardware* feature on a shipped SoC; software alone could not fully
    close it. Apple's fix (iOS 16.6 / CVE-2023-38606) blocked access to the
    affected MMIO ranges, treating the undocumented registers as
    attacker-reachable and gating them.

- **Patch:** apply the iOS update that addresses CVE-2023-38606 (and the companion
  Triangulation CVEs CVE-2023-32434, CVE-2023-32435, CVE-2023-41990).
- **Hardware lesson / hardening:** undocumented "security through obscurity"
  debug/test paths that can write physical memory must be disabled or
  access-controlled in production silicon; DeviceTree/firmware should not leave
  such MMIO blocks reachable from less-privileged contexts.
- **Defense in depth:** PPL-style protections should assume *all* DMA/MMIO write
  paths to protected physical pages are part of the threat model, not just CPU
  stores — see related kernel-level R/W abuse in
  [PTE overwrite for SMEP/NX bypass](page-table-entry-overwrite-for-smep-nx-bypass.md).

## References

- [Operation Triangulation: The last (hardware) mystery — Securelist](https://securelist.com/operation-triangulation-the-last-hardware-mystery/111669/)
- [Operation Triangulation 37C3 talk — Kaspersky blog](https://www.kaspersky.com/blog/triangulation-37c3-talk/50166/)
- [iPhone Triangulation attack abused undocumented hardware feature — BleepingComputer](https://www.bleepingcomputer.com/news/security/iphone-triangulation-attack-abused-undocumented-hardware-feature/)
