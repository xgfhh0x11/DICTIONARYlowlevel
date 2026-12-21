# QEMU guest-to-host escape chain (leak + write)

> The canonical two-stage pattern that turns isolated QEMU device-emulation bugs into host code execution: an info-leak defeats ASLR, then a write primitive hijacks control of the QEMU process.

## Mechanism

!!! note
    A single device-emulation bug rarely yields a host shell. QEMU runs as a host
    user-space process; escaping means executing attacker code in *that* process. The
    invariant a defender relies on is **defense-in-depth**: even a memory bug should be
    hard to weaponise because of ASLR and W^X in the QEMU process. An escape chain
    dismantles that by composing two primitives:

    1. **Information disclosure** — leak bytes from the QEMU heap to recover the
       process `.text` base (and where guest physical memory is mapped in QEMU's VA).
       This neutralises ASLR.
    2. **Controlled write / control-flow hijack** — a separate corruption (heap
       overflow over a function-pointer-bearing object) redirects execution, now aimed
       precisely using the leaked addresses.

    With both, the attacker pivots into a ROP chain that calls e.g. `execv("/bin/sh")`
    in the host process. The boundary crossed is guest→host: guest-supplied device I/O
    ends as host-side code execution.

## Walkthrough

!!! warning
    Conceptual chaining pattern from the public Phrack 70 case study; both CVEs are old
    and patched. No host offsets or weaponised layout are given here.

The Phrack 70 "VM escape — QEMU Case Study" composes two real, patched CVEs:

1. **Leak (ASLR defeat):** trigger the RTL8139 C+ over-read (CVE-2015-5165, see
   [qemu-rtl8139-network-device-emulation-overflow](qemu-rtl8139-network-device-emulation-overflow.md))
   to dump ~64 KB of uninitialised QEMU heap to the guest. Recognisable host objects in
   the dump (function-pointer-bearing `ObjectProperty` chunks) reveal the QEMU `.text`
   base; a recurring value exposes where guest RAM is mapped.
2. **Write (control hijack):** trigger the PCNET heap overflow (CVE-2015-7504, see
   [qemu-pcnet-network-device-emulation-overflow](qemu-pcnet-network-device-emulation-overflow.md))
   to overflow a device buffer and corrupt an adjacent object's function pointer.
3. **Pivot:** using the leaked `.text` base, point the hijacked pointer at a stack pivot
   / ROP chain (gadgets resolved from the now-known QEMU image) that calls `execv` to
   spawn a host process.

```text
guest device I/O ──► (1) RTL8139 over-read  ─► leak QEMU .text base + guest-RAM map
                  └─► (2) PCNET overflow     ─► overwrite fn-ptr with leaked gadget
                                              ─► (3) ROP -> execv("/bin/sh") on host
```

Expected result on a vulnerable host: code execution in the QEMU process (host shell
with QEMU's privileges). On a patched host either stage fails closed.

## Detection

- Host: ASAN/instrumented QEMU flags the constituent over-read/over-write; a QEMU
  process spawning a shell or unexpected child is a strong escape signal (audit/eBPF on
  `execve` parented by `qemu-system-*`).
- A guest exercising obscure legacy device offload paths back-to-back (leak then
  overflow) is behaviourally anomalous.

## Mitigation

- Patch the underlying device CVEs; prefer virtio/vhost over emulated legacy NICs.
- **Sandbox the emulator**: seccomp (`-sandbox on`), sVirt/SELinux, a dedicated
  unprivileged user, and namespaces so even host code-exec is contained.
- Memory-safe device backends (e.g. rust-vmm/virtio in Rust) remove whole bug classes.

## References

- Mehdi Talbi & Paul Fariello, "VM escape — QEMU Case Study", Phrack 70:5 —
  <https://phrack.org/issues/70/5>
