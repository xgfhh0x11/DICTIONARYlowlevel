# CAN BCM UAF (CVE-2023-52922)

> A teardown-ordering bug in the CAN Broadcast Manager frees per-op objects before unregistering their procfs file, leaking kernel memory via a use-after-free read.

## Mechanism

In `net/can/bcm.c`, the CAN Broadcast Manager keeps per-operation `struct bcm_op` objects in two linked lists on the BCM socket `struct bcm_sock` (`bo->tx_ops` and `bo->rx_ops`), plus a procfs entry (`bo->procname`) under `/proc/net/can-bcm/`.

!!! note
    The bug is a lifetime/ordering error in `bcm_release()`: on socket close it tore down the op lists first — freeing each `bcm_op` via `bcm_remove_op()` (`kfree(op)`) — and only afterward called `remove_proc_entry()`. During that window the proc file is still registered, so a concurrent reader drives `bcm_proc_show()`, which iterates the op lists with `list_for_each_entry()` and dereferences freed `bcm_op` memory. KASAN reports a slab-use-after-free read.

The fix (commit `55c3b96074f3`, "can: bcm: Fix UAF in bcm_proc_show()", July 2023) reorders `bcm_release()` to call `remove_proc_entry()` *before* freeing the ops.

## Walkthrough

1. `socket(PF_CAN, SOCK_DGRAM, CAN_BCM)` then `connect()` to a CAN interface (e.g. a `vcan`/`vxcan` device) — connect registers the per-socket procfs file.
2. Populate the op lists: `sendmsg()` a `struct bcm_msg_head` with opcode `TX_SETUP` (tx `bcm_op`) or `RX_SETUP` (rx `bcm_op`) via `bcm_sendmsg()`.
3. Race two threads:
   - Thread A repeatedly `read()`s `/proc/net/can-bcm/<entry>` → `bcm_proc_show()` walks the op lists.
   - Thread B `close()`s the socket → `bcm_release()` frees the `bcm_op` objects before unregistering the proc entry.

In the window, A dereferences freed `bcm_op` memory → UAF read.

??? example "Exploitation primitive"
    Information disclosure. `bcm_proc_show()` prints fields of the freed object; freed SLUB objects contain (encoded) freelist pointers, and a printed `bcm_op` time field rendered via `ktime_to_us()` helps decode them, enabling kernel-pointer / KASLR recovery. Unprivileged reach relies on user namespaces plus virtual CAN (`CONFIG_CAN_VXCAN`).

## Detection

Found via KASAN (slab-UAF read in `bcm_proc_show()`). At runtime, unprivileged `PF_CAN`/`CAN_BCM` usage combined with rapid `/proc/net/can-bcm/` reads racing socket close is anomalous.

## Mitigation

Patch to fixed stable versions (4.14.322, 4.19.291, 5.4.251, 5.10.188, 5.15.123, 6.1.42, 6.4.7+). Disable `CONFIG_CAN_BCM` if unused and restrict unprivileged user namespaces / `vxcan` creation.

## References

- [Use-after-free in CAN BCM subsystem (allelesecurity)](https://allelesecurity.com/use-after-free-vulnerability-in-can-bcm-subsystem-leading-to-information-disclosure-cve-2023-52922/)
- [commit 55c3b96074f3 — can: bcm: Fix UAF in bcm_proc_show()](https://github.com/torvalds/linux/commit/55c3b96074f3f9b0aee19bf93cd71af7516582bb)
