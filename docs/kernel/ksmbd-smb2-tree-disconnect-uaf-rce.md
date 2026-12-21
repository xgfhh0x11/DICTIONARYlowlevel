# ksmbd SMB2_TREE_DISCONNECT UAF RCE (CVE-2022-47939)

> A pre-authentication use-after-free in the Linux in-kernel SMB3 server (ksmbd) reachable through the SMB2_TREE_DISCONNECT handler, allowing remote kernel code execution.

## Mechanism

!!! note
    ksmbd is the in-kernel SMB3 file server shipped since Linux 5.15 (`CONFIG_SMB_SERVER`). Because the protocol state machine runs in kernel context, a memory-safety flaw there is directly exploitable at ring 0 over the network. In `fs/ksmbd/smb2pdu.c`, the SMB2_TREE_DISCONNECT command handler operated on a tree-connect object without first validating that the object still existed and was in a valid state. Concurrent or malformed disconnect requests could free the backing structure while another path still referenced it, producing a classic [use-after-free](../primitive/use-after-free.md). The security boundary crossed is the network-to-kernel trust boundary: an unauthenticated remote peer drives kernel object lifetime. CVSS was rated 9.8–10.0 (critical), unauthenticated, network-reachable on TCP/445.

## Walkthrough

The public ZDI-22-1690 advisory and the upstream fix describe the issue only at a conceptual level. No exploit details are reproduced here.

??? example "Conceptual sequence (from the public advisory)"
    1. A remote peer reaches the ksmbd listener on TCP/445; no valid credentials are required to drive the relevant code path.
    2. SMB2 requests are crafted so that the tree-connect object's lifetime and the SMB2_TREE_DISCONNECT processing overlap.
    3. The disconnect handler operates on the object without confirming it still exists, so a freed structure is referenced again (UAF), yielding at minimum a kernel OOPS and potentially controlled corruption.

??? example "Bug class, not a recipe"
    The fix adds existence/validity checks before the handler dereferences the object. This is the same dangling-reference pattern seen across kernel UAF bugs; turning the OOPS into code execution would additionally require slab grooming and reclamation, which are out of scope for this defensive note.

## Detection

- **Attack-surface inventory first.** Confirm whether ksmbd is even present/loaded: look for the `ksmbd` module (`lsmod`), the `ksmbd.mountd` userspace helper, and a process listening on TCP/445 that is *not* Samba's `smbd`. Most distros do not enable `CONFIG_SMB_SERVER` by default.
- **Kernel crash telemetry.** UAF/OOPS exploitation attempts frequently produce `kernel: BUG`, `general protection fault`, `KASAN: use-after-free`, or ksmbd worker stack traces in `dmesg`/`journald`/`/var/log/kern.log`. Repeated ksmbd OOPS entries are a strong signal.
- **Network anomalies.** Pre-auth SMB2 sessions from untrusted sources, malformed or rapid TREE_CONNECT/TREE_DISCONNECT sequences, and unexpected inbound 445 connections to a host running ksmbd. IDS/NIDS SMB2 decoders and Zeek `smb` logs help here.
- **EDR/host signals.** Unexpected ksmbd kernel worker crashes followed by service restarts, or kernel module faults correlated with external SMB traffic.

## Mitigation

- **Patch.** Fixed in Linux 5.15.61, 5.18.18, and 5.19.2. Update to a patched stable kernel.
- **Disable the module if unused.** `modprobe -r ksmbd` and blacklist it; build without `CONFIG_SMB_SERVER` where possible.

!!! warning
    Prefer the mature userspace Samba (`smbd`) over the in-kernel ksmbd for general file sharing unless ksmbd's performance is specifically required and the kernel is kept current. Kernel-context protocol parsers expand the remote attack surface dramatically.

- **Restrict exposure.** Firewall TCP/445 to trusted segments; never expose ksmbd to the internet. Use host firewalls and network segmentation.
- **Defense in depth.** Enable `CONFIG_KASAN` in test fleets to surface UAFs early, and keep KASLR and other kernel hardening enabled in production.

## References

- [NVD — CVE-2022-47939](https://nvd.nist.gov/vuln/detail/CVE-2022-47939)
- [ZDI-22-1690 advisory](https://www.zerodayinitiative.com/advisories/ZDI-22-1690/)
- [Ubuntu Security — CVE-2022-47939](https://ubuntu.com/security/CVE-2022-47939)
- [SUSE — CVE-2022-47939](https://www.suse.com/security/cve/CVE-2022-47939.html)
