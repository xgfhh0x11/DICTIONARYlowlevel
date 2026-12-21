# QEMU VNC double-cleanup NULL deref (CVE-2023-3354)

> A failed VNC handshake that is also evicted for crossing the connection limit gets cleaned up twice, dereferencing a now-NULL I/O object — a remote, unauthenticated denial of service against the QEMU process.

## Mechanism

!!! note "Why the boundary breaks"
    QEMU's built-in VNC server (`ui/vnc`) runs inside the host QEMU process and
    accepts connections from the network. Each client connection owns I/O
    channel state and a TLS handshake state machine. Two independent code paths
    can decide to tear a connection down: (1) the **connection-limit** check —
    when a new client pushes the count over a threshold, QEMU evicts the oldest
    connection; and (2) the **handshake-failure** path — when a TLS handshake
    errors out, QEMU finishes/disconnects that same connection.

    The flaw is that these two paths are **not mutually exclusive and do not
    record that teardown already happened**. A connection that is still in the
    handshake phase can be selected for eviction, cleaned up once, and then have
    its failing handshake trigger cleanup *again*. The second pass operates on
    fields that the first pass already released or NULLed, producing a NULL
    pointer dereference (CWE-476) and crashing QEMU. The violated invariant is
    **idempotent teardown**: an object's cleanup must run at most once, or must
    be guarded so that a second entry is a no-op. Because the VNC port is
    reachable pre-authentication, any remote peer can drive the race — this is a
    remote unauthenticated DoS, not a guest-privilege issue. See
    [../primitive/null-pointer-dereference.md](../primitive/null-pointer-dereference.md)
    for the general class and
    [../primitive/double-free.md](../primitive/double-free.md) for the closely
    related double-release pattern.

## Walkthrough

Conceptual reconstruction from the public Red Hat advisory/Bugzilla and the
NVD description; logical steps only.

1. An attacker opens enough VNC connections to sit at the configured
   connection limit, leaving at least one peer in the **TLS handshake phase**.
2. A new connection arrives and pushes the count over the threshold, so QEMU
   selects the oldest (still-handshaking) connection for **eviction** and
   runs its teardown.
3. The evicted connection's TLS handshake then **fails**, and the
   handshake-failure path runs teardown a **second time** on the same
   connection object.
4. The second teardown touches an I/O watch / channel pointer that the first
   teardown already removed or NULLed, dereferencing NULL and crashing the
   host QEMU process.

??? example "Root cause shape (illustrative, not the real patch)"
    The disclosure describes "improper I/O watch removal in TLS handshake."
    Conceptually the fix makes watch removal idempotent / guards re-entry:

    ```c
    /* before: unconditional removal can run twice on the same vs */
    g_source_remove(vs->ioc_tag);

    /* after: only remove if still present, then clear the handle */
    if (vs->ioc_tag) {
        g_source_remove(vs->ioc_tag);
        vs->ioc_tag = 0;
    }
    ```

    > "When a client connects to the VNC server, QEMU checks whether the
    > current number of connections crosses a certain threshold and if so,
    > cleans up the previous connection. If the previous connection happens to
    > be in the handshake phase and fails, QEMU cleans up the connection again,
    > resulting in a NULL pointer dereference." — Red Hat / NVD CVE-2023-3354

## Detection

- **Crash signature:** QEMU terminating with SIGSEGV whose backtrace lands in
  the VNC teardown / I/O-watch removal path (`ui/vnc`) is the primary signal;
  core dumps and `coredumpctl`/systemd journal entries capture it.
- **Connection-churn telemetry:** Bursts of short-lived VNC connections that
  repeatedly reach the connection limit, especially with TLS handshakes that
  fail mid-negotiation, are anomalous and visible in VNC server logs and at
  the network layer.
- **Availability monitoring:** Unexpected guest termination (the VM dies with
  its QEMU process) correlated with inbound traffic to the VNC port.

## Mitigation

- **Patch:** Apply the upstream QEMU fix shipped in 8.1.0 and backported by
  distributions (e.g., Red Hat RHSA-2023:5094) that makes the connection
  teardown / I/O-watch removal idempotent.
- **Restrict exposure:** Do not bind the VNC server to public interfaces. Bind
  to localhost and reach it over an SSH tunnel or a management VLAN, and front
  it with authentication; never run an unauthenticated VNC port reachable from
  untrusted networks.
- **Defense in depth:** Run QEMU under seccomp (`-sandbox on`) and svirt/SELinux
  confinement, and use a supervisor (libvirt) that restarts crashed guests so a
  single-shot DoS does not leave the VM permanently down.

## References

- [NVD — CVE-2023-3354](https://nvd.nist.gov/vuln/detail/CVE-2023-3354)
- [Red Hat Bugzilla #2216478 (CVE-2023-3354)](https://bugzilla.redhat.com/show_bug.cgi?id=2216478)
- [Red Hat — CVE-2023-3354](https://access.redhat.com/security/cve/cve-2023-3354)
- [Ubuntu — CVE-2023-3354](https://ubuntu.com/security/CVE-2023-3354)
