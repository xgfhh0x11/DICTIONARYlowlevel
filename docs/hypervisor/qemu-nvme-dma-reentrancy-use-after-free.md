# QEMU NVMe DMA reentrancy use-after-free

> A use-after-free (CVE-2021-3929) in QEMU's NVMe controller where a guest aims a device DMA back at the controller's own MMIO BAR, recursively triggering `nvme_ctrl_reset()` to free queue structures that the in-flight DMA then keeps using.

## Mechanism

!!! note
    QEMU's NVMe model performs guest-directed DMA by calling
    `dma_buf_read()` / `dma_buf_write()` (via `nvme_tx()` / `nvme_map_addr()`), which
    descend into `address_space_rw()`. The isolation invariant is that a DMA
    *destination* is ordinary RAM, so writing it has no side effects on the device
    itself. NVMe breaks this: nothing checked that the DMA target did not overlap the
    controller's **own MMIO BAR0**. By pointing a DMA at BAR0 the guest makes the DMA
    write land on a device register — e.g. the Controller Configuration register —
    which **re-enters** the MMIO write path and invokes `nvme_ctrl_reset()`. Reset
    calls `nvme_free_sq()` and frees submission/completion-queue structures *while the
    original DMA/command processing is still on the stack*, so when control returns,
    `nvme_process_sq()` dereferences freed memory — a reentrancy-induced UAF.

This crosses the guest→host boundary because the freed-then-used objects live in the
QEMU host process: an unprivileged guest can reach the NVMe BAR with no driver, and a
controlled UAF in the host allocator is the precondition for host code execution
(DoS at minimum). It is the same DMA-reentrancy class as the e1000e/Tulip/virtio
reentrancy bugs.

## Walkthrough

Public, already-patched material: QEMU issue #782, ASan trace, and upstream fix
commit `736b01642d85be832385`. Conceptual reproduction path only:

1. Guest sets up an NVMe admin command (e.g. a log-page request) whose DMA PRP/SGL
   destination points into the NVMe **BAR0 MMIO** region rather than guest RAM.
2. The device DMA (`nvme_tx` → `dma_buf_write` → `address_space_rw`) writes into BAR0,
   re-entering `nvme_mmio_write`/`nvme_write_bar`. Writing Controller Configuration
   (CC.EN clear) triggers `nvme_ctrl_reset()`.
3. `nvme_ctrl_reset()` → `nvme_free_sq()` frees queue structures still referenced by
   the outer, in-progress command processing.
4. On unwind, `nvme_process_sq()` writes through the now-dangling pointer →
   use-after-free.

!!! warning
    Historical, patched issue (fixed ~QEMU 7.0). Conceptual only — no host heap
    grooming or weaponized escape chain is provided.

??? example "ASan witness (from the public report, abbreviated)"
    ```
    WRITE of size 2 ... thread T0
      #0 nvme_process_sq      hw/nvme/ctrl.c:5549
    freed by thread T0 here:
      #1 nvme_free_sq         hw/nvme/ctrl.c:3934
      #2 nvme_ctrl_reset      hw/nvme/ctrl.c:5571
    ```

Expected observable: QEMU abort/crash (or ASan UAF report) after a guest issues NVMe
DMA targeting the controller's own MMIO.

## Detection

- Host side: QEMU crash / ASan use-after-free in `nvme_process_sq` with the free in
  `nvme_ctrl_reset`/`nvme_free_sq`.
- Reentrancy guards: builds with `mem_reentrancy_guard` (the later generic mitigation)
  flag/deny device MMIO re-entry during a DMA.
- Behavioral: a guest programming NVMe DMA addresses that fall inside the NVMe BAR is
  anomalous for any real driver.

## Mitigation

- Apply the QEMU fix (commit `736b01642d85be832385`): add `nvme_addr_is_iomem()` and
  reject DMA whose target lies inside BAR0, returning `NVME_DATA_TRAS_ERROR` from
  `nvme_map_addr()` so the device never DMAs to its own MMIO.
- Adopt the generic DMA-reentrancy mitigation (`mem_reentrancy_guard`) that blocks a
  device from re-entering its own MMIO handler mid-DMA.
- Defense-in-depth: deprivilege/sandbox QEMU (seccomp, sVirt) so a host UAF is not
  full host control.

## References

- QEMU issue #782, "nvme: DMA reentrancy issue leads to use-after-free (CVE-2021-3929)": https://gitlab.com/qemu-project/qemu/-/issues/782
- Upstream fix commit `736b01642d85be832385`: https://gitlab.com/qemu-project/qemu/-/commit/736b01642d85be832385
- QiuhaoLi, "Recursive MMIO VM Escape PoC" (CVE-2021-3929/3947): https://github.com/QiuhaoLi/CVE-2021-3929-3947
