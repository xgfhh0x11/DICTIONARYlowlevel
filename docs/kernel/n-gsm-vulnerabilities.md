# n_gsm vulnerabilities (CVE-2024-36016)

> Out-of-bounds write in the Linux `n_gsm` receive path: switching the GSM 0710 mux between basic and advanced option mode mid-frame leaves `gsm->state`/`gsm->len` stale, so `gsm0_receive()` keeps writing past `gsm->buf`.

## Mechanism

!!! note
    `n_gsm` (`drivers/tty/n_gsm.c`) decodes the GSM 07.10 framing of an
    incoming byte stream. It supports two framing variants:

    - **Basic option mode** — uses a length field; the driver tracks how
      many payload bytes remain in `gsm->len` and how many it has copied
      in `gsm->count`, accumulating into the fixed buffer `gsm->buf`.
    - **Advanced option mode** — framing is delimited differently and
      **`gsm->len` is not used** to bound the copy.

    `gsmld_receive_buf()` feeds bytes to the per-mode receiver
    (`gsm0_receive()` for basic, `gsm1_receive()` for advanced). The
    receivers are a byte-at-a-time state machine driven by `gsm->state`.

    The bug is an **out-of-bounds write across a mode reconfiguration**.
    The protocol peer can switch the mux's option mode while a frame is
    in flight, and the reconfiguration **does not reset `gsm->state` or
    `gsm->len`**. The CVE description walks the exact sequence:

    1. Side A configures `n_gsm` in **basic** option mode.
    2. Side B sends a basic-mode frame header advertising **data length 1**.
    3. Side A switches to **advanced** option mode.
    4. Side B sends **2 data bytes** — this exceeds `gsm->len`, but in
       advanced mode `gsm->len` is not consulted, so the bytes are
       accepted.
    5. Side A switches **back to basic** option mode.
    6. Side B keeps sending data. Because neither `gsm->state` nor
       `gsm->len` was reset, `gsm0_receive()` writes **past `gsm->buf`**.

    The invariant violated: **"the receive state machine's length and
    state counters must be reset whenever the framing mode is
    reconfigured."** Cross-mode reconfiguration left the basic-mode
    bookkeeping (`gsm->len`, `gsm->state`) describing data that advanced
    mode never bounded, so the basic-mode copy ran off the end of the
    buffer.

## Walkthrough

This is a peer-driven memory corruption: an attacker controlling the
*other end* of a gsm-mux tty (or both ends in a local LPE setup) drives
the mode toggles. Conceptually:

1. Attach the gsm line discipline and put the mux in basic mode
   (side A):

    ```c
    int ldisc = N_GSM0710;
    ioctl(fd, TIOCSETD, &ldisc);
    // GSMIOC_SETCONF with adaption/encoding = basic option mode
    ioctl(fd, GSMIOC_SETCONF, &cfg_basic);
    ```

2. As side B, write a basic-mode frame header claiming `len == 1`,
   then reconfigure side A to advanced mode and feed 2 payload bytes
   (advanced mode ignores `gsm->len`):

    ```c
    write(peer_fd, basic_header_len1, sizeof(basic_header_len1));
    ioctl(fd, GSMIOC_SETCONF, &cfg_advanced);   // switch mid-frame
    write(peer_fd, two_payload_bytes, 2);       // overruns gsm->len
    ```

3. Switch side A back to basic mode and keep streaming bytes; with
   `gsm->state`/`gsm->len` never reset, `gsm0_receive()` copies past
   the end of `gsm->buf`:

    ```c
    ioctl(fd, GSMIOC_SETCONF, &cfg_basic);
    write(peer_fd, overflow_stream, N);         // writes past gsm->buf
    ```

!!! warning
    The overflow is a linear write into kernel memory adjacent to the
    mux's receive buffer, controllable in both length and content by the
    peer. Combined with slab grooming this is a kernel heap
    out-of-bounds write — a memory-corruption primitive that can lead to
    crash or privilege escalation. CVSS reported around 7.7 (High) /
    6.4 depending on vendor scoring.

The upstream fix hardens `gsm0_receive()` (and `gsm1_receive()`):

- Change the payload-copy bound from an **equality** test
  (`gsm->count == gsm->len`) to a **less-than** test
  (`gsm->count < gsm->len`), so a desynchronized counter can no longer
  step past the intended length.
- Add explicit **upper-bound checks against `MAX_MRU`** on `gsm->len`
  and `gsm->mru`, so corruption of those fields cannot authorize a copy
  larger than the buffer.

Upstream resolution: "tty: n_gsm: fix possible out-of-bounds in
gsm0_receive()", backported widely (fix commits include
`0dbb44b063a651d7b9f061dab6b1030d648042cf` and the mainline
`774d83b008eccb1c48c14dc5486e7aa255731350`).

## Detection

- **KASAN** reports a slab-out-of-bounds write inside `gsm0_receive`
  when the mode-toggle sequence is replayed.
- **Behavioural:** rapid `GSMIOC_SETCONF` toggling between basic and
  advanced option mode while a frame is mid-decode is not normal modem
  traffic and is a strong indicator.
- Confirm the kernel includes the `gsm0_receive`/`gsm1_receive`
  `MAX_MRU` bound checks.

## Mitigation

- Patch to a kernel containing the `gsm0_receive()` OOB fix
  (CVE-2024-36016 resolution).
- Blocklist the `n_gsm` module on systems that do not use GSM 0710
  multiplexing.
- Gate attaching the gsm line discipline behind `CAP_NET_ADMIN` to keep
  the receive path unreachable from unprivileged code.

## References

- [CVE-2024-36016 — Ubuntu Security (tty: n_gsm gsm0_receive OOB)](https://ubuntu.com/security/CVE-2024-36016)
- [CVE-2024-36016 — Snyk (fix commit list)](https://security.snyk.io/vuln/SNYK-ALMALINUX9-KERNELDOC-8325245)
- [CVE-2024-36016 — Red Hat advisory RHSA-2024:5692](https://access.redhat.com/errata/RHSA-2024:5692)
