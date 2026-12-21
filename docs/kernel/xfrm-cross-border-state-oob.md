# xfrm cross-border state OOB (CVE-2017-7184)

> A missing bounds check in the Linux IPsec (XFRM) replay-state update lets a CAP_NET_ADMIN user read and write past the replay state buffer, demonstrated at Pwn2Own 2017 by Chaitin Security via ZDI.

## Mechanism

!!! note "Invariant: a user-supplied window size must fit the allocated state buffer"
    The XFRM (IP transformation / IPsec) subsystem stores anti-replay state in a buffer whose size is fixed when the state is created. When userspace updates the anti-replay parameters via an `XFRM_MSG_NEWAE` netlink message, the kernel must verify that the supplied `replay_window` (and related lengths) still fit inside that already-allocated replay state buffer.

    In `net/xfrm/xfrm_user.c`, `xfrm_replay_verify_len()` (called from `xfrm_new_ae()`) failed to validate that the user-specified `replay_window` was within the replay state buffer. A larger-than-allocated window therefore lets the kernel index past the buffer — a **heap out-of-bounds read and write** ("cross-border" beyond the allocation). Controlling adjacent heap contents converts the OOB into a local privilege escalation. Reaching the path requires `CAP_NET_ADMIN`, but on kernels with **unprivileged user namespaces** enabled, an ordinary user can obtain that capability inside a new namespace — widening the attack surface dramatically.

## Walkthrough

!!! warning "Conceptual reconstruction from the public oss-sec/ZDI disclosure"
    1. (On a vulnerable kernel) gain `CAP_NET_ADMIN` — directly if privileged, or by creating an unprivileged user namespace where the capability is granted.
    2. Create an XFRM state with a normally-sized anti-replay window, allocating the fixed replay state buffer.
    3. Send an `XFRM_MSG_NEWAE` update carrying an oversized `replay_window` whose length is *not* re-validated against the buffer.
    4. Subsequent replay-state processing indexes beyond the buffer, giving an out-of-bounds read/write in kernel heap.
    5. Groom the slab so a useful target object sits adjacent; corrupt it to escalate to root.

## Detection

- **Auditd / netlink telemetry:** unexpected `XFRM_MSG_NEWAE` (and XFRM state creation) from non-network-management processes is suspicious on most workloads.
- Flag processes creating **user namespaces** and immediately exercising `CAP_NET_ADMIN` networking config — a common privilege-escalation pattern.
- **Crash/oops signatures:** SLUB/SLAB corruption, KASAN out-of-bounds reports in `xfrm_replay_*` / `xfrm_new_ae` paths.
- Kernel hardening telemetry (slab redzone / freelist hardening) tripping near XFRM allocations.

## Mitigation

- Apply the upstream fix that adds proper bounds validation of `replay_window` against the replay state buffer (fixed in stable trees after 4.10.6; vendor backports from SUSE/Ubuntu/Amazon).
- **Disable unprivileged user namespaces** where not required (`kernel.unprivileged_userns_clone=0` / `user.max_user_namespaces=0`) to remove the unprivileged path to `CAP_NET_ADMIN`.
- Enable slab/heap hardening (`CONFIG_SLAB_FREELIST_HARDENED`, redzoning, KASAN in test fleets) to detect/blunt OOB corruption.
- Restrict `CAP_NET_ADMIN` via seccomp/least privilege for untrusted workloads.

## References

- [oss-sec — CVE-2017-7184: Local privilege escalation in XFRM framework](https://seclists.org/oss-sec/2017/q1/694)
- [SUSE — CVE-2017-7184 advisory](https://www.suse.com/security/cve/CVE-2017-7184.html)
- [Ubuntu — CVE-2017-7184](https://ubuntu.com/security/CVE-2017-7184)
