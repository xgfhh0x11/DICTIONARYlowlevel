# VirtualBox E1000 integer underflow heap overflow (ACPI write primitive)

> A VirtualBox guest-to-host escape in the emulated Intel E1000 NIC: an integer underflow in `e1kFallbackAddToFrame` (TCP-segmentation path) yields a host heap overflow, turned via the EEPROM into a write primitive and via ACPI SMBus state into a read primitive.

## Mechanism

!!! note
    VirtualBox emulates the Intel 82540EM (E1000) NIC inside the host `VBoxHeadless`/
    `VirtualBox` process. The guest drives transmit by posting descriptors describing
    a packet; with TCP segmentation (TSE) enabled, the device reassembles segments in
    a host buffer. The isolation invariant is that the running offset into that buffer
    stays within the buffer. `e1kFallbackAddToFrame()` computes remaining space as
    `cb = u16MaxPktLen - pThis->u16TxPktLen`. By crafting context+data descriptors so
    the already-accumulated `u16TxPktLen` exceeds the (shrunk) `u16MaxPktLen`, the
    subtraction **underflows to ~0xFFFFFFFF**, defeating the subsequent
    `cb > u20DTALEN` check and letting `e1kFallbackAddSegment` `PDMDevHlpPhysRead`
    far more bytes than the buffer holds — a host **heap out-of-bounds write**
    crossing the guest→host boundary, reachable from guest ring-3 in NAT mode.

## Walkthrough

Public reference: MorteNoir's `virtualbox_e1000_0day` (affects VirtualBox ≤ 5.2.20;
related to CVE-2017-10235 / CVE-2019-2722). Conceptual, already-public path:

1. **Trigger underflow** with a five-descriptor sequence
   `[context_1, data_2, data_3, context_4, data_5]`:
   - `context_1` sets max segment size `0x3010`; `data_2`+`data_3` accumulate `0x10`
     bytes into `u16TxPktLen`, `data_3` sets end-of-packet (early return from
     `e1kLocateTxPacket`).
   - `context_4` shrinks max segment size to `0xF`; `data_5` (`0x4188` bytes) makes
     `0xF - 0x10` underflow.
2. The oversized `cb` reaches:
   ```c
   PDMDevHlpPhysRead(pThis->CTX_SUFF(pDevIns), PhysAddr,
                     pThis->aTxPacketFallback + pThis->u16TxPktLen, u16Len);
   ```
   overflowing `aTxPacketFallback[0x3FA0]` into the adjacent `EEPROM93C46`.
3. **Write primitive:** corrupting EEPROM fields (`m_fWriteEnabled`, `m_u16Addr`,
   `m_u16Word`) makes `storeWord()` write a controlled 16-bit value at a controlled
   heap offset (`m_au16Data[u32Addr] = u16Value`).
4. **Read primitive:** the write targets `ACPIState::u8SMBusBlkIdx`, overflowing the
   32-byte `au8SMBusBlkDat` read via guest I/O port `0x4107`, leaking `VBoxDD.so`
   pointers to defeat ASLR.
5. With loopback enabled the same underflow also reaches `e1kHandleRxPacket`'s stack
   buffer `rxPacket[E1K_MAX_RX_PKT_SIZE]` (`0x4000`), overwriting a saved return
   address for a ROP chain that spawns a host process and cleanly continues the VM.

!!! warning
    Public, patched issue documented for the bug class. Exact ROP/host offsets are
    omitted; this is the conceptual chain.

## Detection

- Host side: `VirtualBox`/`VBoxHeadless` crashes or unexpected child processes
  correlated with E1000 TX activity; ASAN builds flag the OOB in
  `e1kFallbackAddToFrame`/`e1kHandleRxPacket`.
- Behavioral: a guest issuing TSE descriptor sequences that shrink max-segment-size
  below the already-accumulated length is anomalous for a real NIC driver.

## Mitigation

- Apply Oracle's VirtualBox fix (CVE-2017-10235 / CVE-2019-2722) validating
  `u16MaxPktLen` vs `u16TxPktLen` before the subtraction.
- Use the paravirtualized virtio-net adapter instead of E1000 where possible, or
  restrict NIC emulation exposed to untrusted guests.
- Defense-in-depth: run the VM process deprivileged/sandboxed.

## References

- MorteNoir, "VirtualBox E1000 Guest-to-Host Escape" (README): https://github.com/MorteNoir1/virtualbox_e1000_0day/blob/master/README.md
- STAR Labs — (CVE-2019-2722) Oracle VirtualBox e1000 Integer Underflow: https://starlabs.sg/advisories/19/19-2722/
