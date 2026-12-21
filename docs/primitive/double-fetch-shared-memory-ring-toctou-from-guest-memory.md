# Double-fetch / shared-memory ring TOCTOU from guest memory

> A device model reads a guest-shared value twice; the guest mutates it in between.

## Mechanism

A hypervisor/device-model reads a value (offset, length, command type) from memory
shared with the guest, validates it, and then **reads it again** for use. Between the
validating fetch and the use fetch a second guest vCPU mutates the value, so the
bounds check passes on a safe value while the use operates on a malicious one. This
is CWE-367 (TOCTOU) specialised to a single shared location — hence "double-fetch".

!!! warning
    Even code that reads a field "once" in C can be compiled into **two** memory
    loads, reintroducing the race unless the shared pointer is `volatile`. QEMU's
    guidance is explicit: device emulation must copy descriptors/structures out of
    guest RAM and process only the local copy, because multi-vCPU guests can mutate
    guest RAM while emulation runs.

## Walkthrough

CVE-2018-2844 (VirtualBox VBVA/VDMA): the handler reads `pCmd->enmType` from
guest-shared VRAM. GCC compiled the bounds check and the jump-table dispatch as two
separate loads of the same field:

```asm
cmp   dword ptr [r12], 0Ah   ; FETCH 1: bounds-check enmType <= 10
ja    DEFAULT_CASE
mov   eax, [r12]             ; FETCH 2: re-read enmType for jump index
movsxd rax, dword ptr [rbx+rax*4]
add   rax, rbx
jmp   rax                    ; dispatch on the second, attacker-mutated value
```

A second vCPU rewrites `enmType` in the shared buffer between the two loads, so the
check passes (value <= 10) but the jump uses an out-of-bounds index, redirecting
control flow. The virtio analogue is the same pattern on a vring descriptor's
`addr`/`len`: validate length, then re-read it for the copy — which is why QEMU
mandates copying descriptors locally before use.

## Detection

Dynamic double-fetch detectors (e.g. cache-coherence / record-replay tooling) flag
two loads of the same guest address inside one handler. Code review for
non-`volatile` reads of guest RAM followed by re-reads; fuzzing with a concurrent
vCPU mutating the shared ring.

## Mitigation

Copy the value/descriptor into hypervisor-local storage **once**, then validate and
use only the copy (single-fetch discipline). Mark shared mappings `volatile` to stop
the compiler from splitting one read into two.

## References

- [CWE-367: Time-of-check Time-of-use (TOCTOU) Race Condition](https://cwe.mitre.org/data/definitions/367.html)
- [Void Security: CVE-2018-2844 VirtualBox VBVA/VDMA double-fetch](https://www.voidsecurity.in/2018/08/from-compiler-optimization-to-code.html)
- [QEMU: Secure Coding Practices (Guest Memory Access)](https://www.qemu.org/docs/master/devel/secure-coding-practices.html)
