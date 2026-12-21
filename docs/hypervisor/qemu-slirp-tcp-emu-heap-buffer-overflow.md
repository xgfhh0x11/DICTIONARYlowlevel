# QEMU slirp tcp_emu() heap buffer overflow

> A heap buffer overflow in slirp's application-layer protocol emulation (`tcp_emu()`, CVE-2019-6778) reachable from a guest using QEMU user-mode networking.

## Mechanism

!!! note
    QEMU's `-netdev user` (a.k.a. **slirp**) is a user-space TCP/IP stack that lets a
    guest reach the network without host privileges. To make legacy protocols work
    through its NAT, slirp **rewrites application-layer payloads inline** in
    `tcp_emu()` (`slirp/tcp_subr.c`) — e.g. IRC DCC, FTP `PORT`, and identd — patching
    embedded IP:port strings. The isolation invariant: any rewrite must fit within the
    space accounted for in the socket buffer (`sbuf`/`mbuf`) that holds the segment.
    CVE-2019-6778 breaks it: `tcp_emu()` appends the rewritten substitution into the
    buffer **without re-checking the remaining room** (`m->m_len` / `sodata`), so a
    crafted application-layer message makes the emulator write past the heap allocation.
    That out-of-bounds write lands in the QEMU host process heap — a guest-controlled
    corruption crossing the guest→host boundary.

## Walkthrough

!!! warning
    Historical, patched issue (QEMU ≤ 3.0 / pre-fix libslirp). Conceptual only; based on
    the public CVE and patch — no weaponised host layout.

1. Start a guest with user networking: `-netdev user,id=n0 -device e1000,netdev=n0`.
2. From the guest, drive a protocol that `tcp_emu()` rewrites (e.g. an IRC session whose
   DCC message carries an over-long address field), so the substitution slir writes is
   larger than the original token and exceeds the segment buffer's free space.
3. `tcp_emu()` copies the substitution past the end of the `mbuf` data region.

```c
/* shape of the unchecked rewrite (illustrative) */
// tcp_emu(): builds "DCC ... <ip> <port> ..." replacement
// then: memcpy(m->m_data + m->m_len, buf, n);   // n not bounded vs free space
```

Expected observable: on a vulnerable build, the over-write corrupts adjacent heap and
typically crashes QEMU (or is steered toward control data); on a patched build the
emulation bails out when the substitution would not fit.

## Detection

- Host: ASAN/instrumented QEMU flags the OOB write in `tcp_emu()`; QEMU crashes with
  heap corruption while a guest uses `-netdev user`.
- Behavioural: guests emitting malformed IRC/FTP control messages purely to enlarge
  `tcp_emu()` substitutions are anomalous.

## Mitigation

- Apply the libslirp/QEMU fix for CVE-2019-6778 (bounds-check the substitution length).
- Avoid `-netdev user` for untrusted guests; prefer `tap`/vhost-net (no `tcp_emu` path).
- Run device/network emulation sandboxed (seccomp, sVirt) for defense-in-depth.

## References

- CVE-2019-6778 (NVD) — heap buffer overflow in `tcp_emu()` in `slirp/tcp_subr.c`:
  <https://nvd.nist.gov/vuln/detail/CVE-2019-6778>
