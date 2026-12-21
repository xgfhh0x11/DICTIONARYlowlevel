# QEMU 9pfs TOCTOU use-after-free (CVE-2021-20181)

> A race condition in QEMU's 9pfs server lets a malicious 9P client desynchronize the per-client open-fid/file-descriptor state and reach freed memory in the host QEMU process — a guest-to-host use-after-free.

## Mechanism

!!! note "Why the boundary breaks"
    The 9pfs (Plan 9 filesystem / virtio-9p) backend exports a host directory
    to a guest. 9P requests are dispatched as **coroutines** in the host QEMU
    process, and per-client state — notably the list of open "fids" and their
    underlying host file descriptors — is shared mutable state. Some operations
    (a path/fid is validated, then later dereferenced or closed) form a
    **time-of-check / time-of-use** window: a second, concurrent request from
    the same client can mutate or free the object after it was checked but
    before it is used. The Red Hat analysis frames it as *"improper
    synchronization of [the] list [of open file descriptors]"* leading to a
    use-after-free. The isolation invariant being violated is that **guest-
    pacing must not be able to interleave host-side object lifetime against an
    in-flight reference** — when it can, the host follows a dangling pointer,
    which the advisory notes may allow privilege escalation on the host.
    See [../primitive/time-of-check-time-of-use.md](../primitive/time-of-check-time-of-use.md)
    and [../primitive/use-after-free.md](../primitive/use-after-free.md).

## Walkthrough

Conceptual reconstruction from the public CVE/Bugzilla and the upstream fix
commit; logical steps only, not a working exploit.

1. A guest attaches a 9pfs export (e.g. a virtio-9p `-fsdev`/`-virtfs` mount)
   and acts as a malicious 9P client able to issue many concurrent requests.
2. The client drives operations that **share the open-fid / fd list** and races
   them: one request establishes or references a fid/fd while another tears the
   same state down (close/reset path), exploiting the coroutine interleave.
3. Because the list is mutated without sufficient synchronization, a reference
   captured under the "check" can be used after the partner request has freed
   it — the host QEMU process performs a **use-after-free**.

??? example "Advisory description"
    > "A race condition flaw was found in the 9pfs server implementation of
    > QEMU up to and including 5.2.0. This flaw allows a malicious 9p client to
    > cause a use-after-free error, potentially escalating their privileges on
    > the system." — NVD CVE-2021-20181

## Detection

- **Sanitizer signal:** On ASan/Valgrind-instrumented QEMU builds, a
  heap-use-after-free is reported in the 9pfs request path under concurrent
  client load — the most direct confirmation.
- **Host crash telemetry:** Unexpected `SIGSEGV`/abort of the QEMU process
  correlated with bursts of 9P traffic from a single guest; core dumps pointing
  into freed 9pfs/fid structures.
- **Behavioral:** A guest issuing an abnormally high rate of concurrent,
  interleaved 9P fid open/clunk/reset operations is anomalous for normal
  filesystem use and worth flagging in device-model logging.

## Mitigation

- **Patch:** Apply the upstream QEMU fix
  (commit `89fbea8737e8f7b954745a1ffc4238d377055305`), which corrects the
  synchronization of the open-fid/descriptor handling so the lifetime race is
  closed. Fixed in releases after 5.2.0.
- **Reduce attack surface:** Do not export 9pfs to untrusted guests. Red Hat
  noted its shipped `qemu-kvm` is unaffected because *it does not include the
  virtio-9p backend* — disabling/omitting 9p where unneeded removes the path.
- **Sandboxing / defense in depth:** Run QEMU under seccomp (`-sandbox on`) and
  an svirt/SELinux confinement profile so a post-UAF primitive is constrained
  to the device-model process's reduced privilege set.

## References

- [NVD — CVE-2021-20181](https://nvd.nist.gov/vuln/detail/CVE-2021-20181)
- [Red Hat Bugzilla #1927007](https://bugzilla.redhat.com/show_bug.cgi?id=1927007)
- [Upstream QEMU fix commit 89fbea87](https://git.qemu.org/?p=qemu.git;a=commit;h=89fbea8737e8f7b954745a1ffc4238d377055305)
- [ZDI-21-159](https://www.zerodayinitiative.com/advisories/ZDI-21-159/)
