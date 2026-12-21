# QEMU eth_get_gso_type reachable assertion (CVE-2020-27617)

> A guest-to-host denial of service in QEMU's network helper layer where a packet lacking a recognized Layer-3 protocol reaches `eth_get_gso_type()`, trips a `g_assert`, and aborts the host QEMU process.

## Mechanism

!!! note
    When an emulated NIC offers segmentation offload (TSO/GSO), QEMU's shared
    Ethernet helper `eth_get_gso_type()` in `net/eth.c` maps the packet's
    Layer-3 EtherType to a GSO type. The code assumed the L3 protocol is always
    one it recognizes (IPv4 / IPv6) and encoded that assumption as an
    **assertion** rather than a runtime check. A guest can submit a frame whose
    L3 protocol value is neither — the assertion's condition is false, `g_assert`
    fires, and QEMU calls `abort()`. This is a **reachable assertion** (CWE-617):
    attacker-controlled input drives an `assert` that is meant only to catch
    "impossible" internal states. Because the abort kills the *host* QEMU process,
    an unprivileged guest crosses the guest→host boundary as a clean denial of
    service.

A reachable assertion is a softer cousin of memory corruption: no OOB write, but
the same boundary crossing and DoS outcome. Compare the OOB device cases
[qemu-es1370-audio-oob-access](qemu-es1370-audio-oob-access.md) and
[qemu-arm-gic-oob-heap-access](qemu-arm-gic-oob-heap-access.md).

## Walkthrough

From the public, already-patched advisory (QEMU launchpad bug 1878067,
oss-security, Red Hat / SUSE). Conceptual reproduction only.

1. The guest drives an emulated NIC whose transmit path runs packets through the
   GSO/offload helper.
2. It sends a frame whose Ethernet payload has **no valid L3 protocol** (a missing
   or unrecognized EtherType where IPv4/IPv6 was assumed).
3. The send path reaches `eth_get_gso_type()`; the protocol fails the assumed
   case, the assertion's condition is false, and `g_assert` triggers `abort()`.
4. The host QEMU process terminates — a host DoS from a single crafted packet.

!!! warning
    Historical, patched issue (QEMU ~4.2.1 / 5.0, found via fuzzing). This entry
    stays conceptual; the trigger is simply "a packet with no valid L3 protocol."

??? example "Reachable-assertion → graceful-handling (shape of the fix)"
    ```c
    /* before: assert that the L3 protocol is one of the expected cases */
    /* g_assert(...);                      // attacker-reachable -> abort() */

    /* after: handle the unexpected protocol without aborting */
    default:
        return 0;   /* no GSO; drop/treat as non-offloaded instead of abort */
    ```

## Detection

- Host side: QEMU exits via `abort()` / SIGABRT with a backtrace through
  `eth_get_gso_type` (`net/eth.c`); glib "assertion failed" messages in host logs.
- Behavioral: a guest emitting frames with malformed/absent L3 EtherType into an
  offload-capable NIC immediately before QEMU death is the signal.
- Crash-loop tied to one guest indicates an intentional DoS rather than a fluke.

## Mitigation

- Apply the upstream QEMU fix for CVE-2020-27617, which removes the assert in
  `eth_get_gso_type()` and handles the unexpected L3 protocol gracefully (distro
  backports: Debian, Ubuntu, Red Hat, SUSE).
- Defense-in-depth: confine QEMU (seccomp, SELinux/sVirt) and apply automatic
  restart/quarantine so an assert-abort is a bounded interruption.
- Where feasible, build QEMU with assertions handled as recoverable errors in the
  network path rather than process aborts.

## References

- QEMU launchpad bug 1878067 — assertion failure in eth_get_gso_type: https://bugs.launchpad.net/qemu/+bug/1878067
- oss-security — CVE-2020-27617 (assert failure via eth_get_gso_type): https://www.openwall.com/lists/oss-security/2020/11/02/1
- Red Hat Bugzilla 1891668 — CVE-2020-27617: https://bugzilla.redhat.com/show_bug.cgi?id=1891668
