# Attacking the Qualcomm Adreno GPU (Project Zero)

> Ben Hawkes (Project Zero) demonstrates that the Qualcomm kgsl GPU driver exposes a privileged attack surface to any sandboxed Android app via `/dev/kgsl-3d0`, culminating in kernel PC control through scratch-buffer corruption (CVE-2019-10567 / CVE-2020-11179).

## Mechanism

!!! note
    The Qualcomm kgsl driver maintains a one-page **scratch buffer** shared between the CPU and the GPU firmware. The kernel reads GPU ring-buffer read-pointers (RPTR) from this mapping via `kgsl_sharedmem_readl()` to calculate available ring space. Critically, the scratch buffer is also writable from the GPU side — any GPU command that can write to GPU-accessible memory can therefore poison the RPTR values the kernel trusts. Because `adreno_get_rptr()` returns the unchecked value from scratch, an attacker who can issue raw GPU commands can make the kernel believe the ring has far more free space than it actually does, triggering a ring-buffer overwrite.

    The invariant that breaks: **the kernel never validates that RPTR values read from the scratch buffer are within the actual ring-buffer bounds before calculating available write space.**

    CVE-2019-10567 (Guang Gong, Aug 2019) originally exposed this; Qualcomm's patch randomised the scratch buffer's GPU address but failed to prevent GPU writes to it. CVE-2020-11179 (Ben Hawkes, Jun 2020) is the incomplete-patch bypass that addresses the root cause: protecting scratch memory during indirect-branch execution.

## Walkthrough

**Attack surface entry point**

```
$ ls -la /dev/kgsl-3d0
crw-rw-rw- 1 system system ... /dev/kgsl-3d0

# SELinux allows untrusted apps to open it:
# allow untrusted_app gpu_device:chr_file { ioctl open read write map ... };
```

Any APK can call `open("/dev/kgsl-3d0", O_RDWR)` and then issue ioctls without additional permissions.

**Step 1 – Allocate shared memory and recover scratch address**

```c
// Allocate GPU-accessible memory
struct kgsl_gpumem_alloc alloc = { .size = 4096, .flags = KGSL_MEMFLAGS_GPUREADONLY };
ioctl(fd, IOCTL_KGSL_GPUMEM_ALLOC, &alloc);

// Submit CP_MEM_TO_MEM GPU commands that read from the ring's RPTR location
// to recover or brute-force the randomised scratch GPU VA (~2721 candidates)
```

Without RPTR disclosure, the attacker iterates roughly 2 721 possible scratch locations (average ~7.5 minutes on device) until write-back confirms the correct address.

**Step 2 – Corrupt RPTR via CP_MEM_WRITE**

```c
// GPU command packet that writes an attacker-controlled value to scratch+offset
uint32_t pkt[] = {
    pm4_type3_packet(CP_MEM_WRITE, 3),
    scratch_gpuva + RPTR_OFFSET,   // destination: RPTR slot in scratch
    0xdeadbeef,                     // fake RPTR — far behind real WPTR
    0x00000000
};
submit_ib(fd, pkt, sizeof(pkt));
```

The kernel now believes the ring has free space when it does not, allowing the next submission to overwrite ring entries beyond the true allocation.

**Step 3 – Race context-switch operations**

Ring-buffer context-switch code runs with protected mode disabled. The exploit stalls GPU execution with `CP_WAIT_REG_MEM`, times the RPTR write so that the overwrite lands on a legitimate context-switch packet, and replaces it with an attacker-controlled indirect branch.

**Step 4 – Arbitrary physical memory mapping**

With protected mode disabled during the hijacked indirect branch, the exploit modifies `TTBR0` (GPU page-table base) to point to attacker-built fake page tables, mapping arbitrary physical addresses as GPU-writable.

**Step 5 – Kernel compromise**

```
# Map kernel .text as GPU-writable, overwrite sys_call_table entry
# Demonstrated on Pixel 3a (kernel 4.9.200, build QQ2A.200501.001.B3)
# Success rate ~20% per attempt (repeatable)
```

## Detection

- Unexpected GPU command buffer submissions from `untrusted_app`-labelled processes that contain `CP_MEM_WRITE` targeting abnormally low GPU VAs (scratch range).
- Kernel audit of `adreno_get_rptr()` call sites for out-of-bounds RPTR values.
- `kgsl` driver telemetry: ring-buffer overflow counters incrementing unexpectedly.

## Mitigation

- **CVE-2020-11179 patch**: Qualcomm added firmware-side restrictions preventing GPU commands from writing to the scratch buffer while indirect-branch execution is active (protected-mode enforcement).
- Restrict `IOCTL_KGSL_GPU_COMMAND` to privileged SELinux domains where feasible.
- Validate RPTR values in `adreno_get_rptr()` against ring-buffer bounds before use.

## References

- [Project Zero: Attacking the Qualcomm Adreno GPU (Ben Hawkes, Sep 2020)](https://projectzero.google/2020/09/attacking-qualcomm-adreno-gpu.html)
- [NVD: CVE-2019-10567](https://nvd.nist.gov/vuln/detail/CVE-2019-10567)
- [NVD: CVE-2020-11179](https://nvd.nist.gov/vuln/detail/CVE-2020-11179)
- [Hacker News discussion](https://news.ycombinator.com/item?id=24415760)
