# QEMU SLIRP ip_reass heap overflow (CVE-2019-14378)

> A crafted, large fragmented IPv4 packet over SLIRP ("user") networking drives a heap overflow in libslirp's IP reassembly because the first fragment's size is mishandled.

## Mechanism

!!! note "Why the boundary breaks"
    SLIRP reassembles fragmented IPv4 packets in `ip_reass()`
    (`slirp/src/ip_input.c`, libslirp 4.0.0). When the **first** fragment is
    larger than the inline mbuf buffer (`m_dat[]`), the mbuf is switched to an
    external backing (`m_ext`), but the reassembly trim/copy arithmetic still
    assumes the inline layout. The crossed invariant: *fragment offsets and copy
    lengths must be validated against the actual mbuf backing and the payload
    bounds set by the first fragment*. Subsequent fragments were not verified to
    stay within those bounds, so the copy writes past the host heap allocation
    (NVD: CWE-787 OOB write, CWE-755). Result: host QEMU crash, potential RCE.

## Walkthrough

Conceptual, from the public advisory and fix.

1. Guest uses SLIRP user-mode networking (`-netdev user,...`).
2. Guest sends crafted fragmented IPv4 packets where the first fragment exceeds
   the inline mbuf buffer.
3. `ip_reass()` reassembles using inline-layout assumptions on an
   externally-backed mbuf → heap OOB write.

## Detection

- **Host-side:** QEMU crash during guest network activity; ASan/heap-guard flags
  the OOB in `ip_reass`.
- **Network telemetry:** Anomalous IPv4 fragmentation from a guest (unusual first
  fragment sizes / overlapping fragments).

## Mitigation

- **Patch:** Fixed in libslirp > 4.0.0 by commit
  `126c04acbabd7ad32c2b018fe10dfac2a3bc1210` ("Do not reassemble fragments
  pointing outside of the original payload"), which drops out-of-bounds
  fragments.
- **Configuration workaround:** Prefer a tap/bridge backend over SLIRP for
  untrusted guests, or disable user-mode networking when not needed.

## References

- [NVD — CVE-2019-14378](https://nvd.nist.gov/vuln/detail/CVE-2019-14378)
- [Red Hat Bugzilla 1734745 — CVE-2019-14378](https://bugzilla.redhat.com/show_bug.cgi?id=1734745)
