# VirtualBox VBVA/HGSMI double-fetch escape

> A VirtualBox guest-to-host escape (CVE-2018-2844, related CVE-2018-2698) where a compiler-introduced double-fetch of a command type field in the VBVA/HGSMI path lets a guest desync a bounds check from a jump-table dispatch and execute code in the host VM process.

## Mechanism

!!! note
    VirtualBox's Video Acceleration (VBVA) runs on top of **HGSMI**, the
    Host-Guest Shared Memory Interface, implemented in the VGA device's **VRAM**
    (physical base `0xE0000000`, ~16 MB), mapped into both guest kernel and host VM
    process. The guest writes command buffers into VRAM and notifies the host via the
    HGSMI guest I/O port (`0x3d0`). The isolation invariant is that the host validates
    a command's type/size **once** and then acts on that same validated value. The bug
    is a **double-fetch**: in `vboxVDMACmdExec()` the command's `pCmd->enmType` lives
    in shared VRAM and is **not** marked `volatile`, so the compiler re-loads it — once
    for the bounds compare and again to index a jump table. A second guest vCPU can
    flip `enmType` in the gap, so a value that passed the check indexes the jump table
    out of range, reaching attacker-influenced dispatch. Because VRAM is mapped
    RWX in the host process, the guest can place shellcode there and use relative
    jump-table addressing to reach it — a host-context execute that crosses the
    guest→host boundary (Linux hosts for CVE-2018-2844; CVE-2018-2698 affects all
    hosts as a VRAM-relative arbitrary R/W).

## Walkthrough

Public reference: voidsecurity "From Compiler Optimization to Code Execution"
(CVE-2018-2844). Conceptual, already-patched path:

1. Set up an HGSMI command buffer in VRAM (`HGSMIBUFFERHEADER` + payload +
   `HGSMIBUFFERTAIL`); kick the host by writing the buffer offset to port `0x3d0`.
2. On a multi-vCPU guest, one vCPU submits a VBVA/VDMA command whose `enmType` passes
   the host bounds check in `vboxVDMACmdExec()`.
3. A second vCPU concurrently rewrites `enmType` in shared VRAM before the host
   re-fetches it for the jump-table index — the **double-fetch** race.
4. The out-of-range index dispatches to attacker-influenced control; with VRAM mapped
   RWX, the PoC fills VRAM with NOPs and places shellcode at high pages so relative
   addressing lands in VRAM, defeating ASLR without an info leak.
5. Result: host-process code execution (CVE-2018-2698 instead yields a
   VRAM-relative arbitrary read/write primitive in the userland host process).

!!! warning
    Public, patched issue documented for the bug class. The entry omits exploit
    geometry and host offsets; it is the conceptual race.

??? example "Why the double-fetch exists (illustrative)"
    ```c
    /* pCmd points into shared, guest-writable VRAM, NOT volatile */
    if (pCmd->enmType >= LIMIT) return;     /* fetch #1: bounds check */
    dispatch[pCmd->enmType](pCmd);          /* fetch #2: re-read, can differ */
    ```

## Detection

- Host side: VM-process crashes correlated with bursts of HGSMI port `0x3d0`
  notifications and concurrent VRAM writes from multiple vCPUs.
- Behavioral: rapid in-place mutation of VBVA command-type fields between submission
  and processing is anomalous for a normal video driver.

## Mitigation

- Apply Oracle's VirtualBox fix for CVE-2018-2844 / CVE-2018-2698 (copy the command
  out of shared memory before validating/dispatching, or mark the fetch `volatile`
  and validate the local copy).
- Disable VBVA/3D acceleration where not needed to shrink the shared-memory display
  attack surface; do not map shared device buffers RWX.
- Defense-in-depth: sandbox/deprivilege the VM process.

## References

- voidsecurity, "From Compiler Optimization to Code Execution - VirtualBox VM Escape - CVE-2018-2844": https://www.voidsecurity.in/2018/08/from-compiler-optimization-to-code.html
- Exploit-DB 45372 — VirtualBox 5.2.6 VM Escape: https://www.exploit-db.com/exploits/45372
