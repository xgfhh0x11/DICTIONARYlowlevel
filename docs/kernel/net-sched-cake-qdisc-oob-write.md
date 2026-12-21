# net/sched CAKE qdisc OOB write (CVE-2024-36974)

> The CAKE qdisc's TCP-option parser walks options without bounding the option length, reading past the packet buffer — a real `sch_cake` out-of-bounds bug. Note: the CVE in this title (CVE-2024-36974) does **not** describe a CAKE bug; see the caveat below.

!!! warning "CVE attribution caveat"
    Verified against NVD and distro trackers: **CVE-2024-36974 is a `taprio`
    qdisc bug**, not a CAKE one. Its description reads *"net/sched: taprio:
    always validate TCA_TAPRIO_ATTR_PRIOMAP"* — a missing-validation issue that
    lets userspace inject an unvalidated priomap on the second `taprio_change()`
    call. It is not an out-of-bounds write in `sch_cake`.

    The genuine `sch_cake` out-of-bounds memory-safety bug is
    **CVE-2021-47243** — *"sch_cake: Fix out of bounds when parsing TCP options
    and header"* — and it is an out-of-bounds **read**, not a write. This page
    documents that real CAKE bug; treat the titled CVE/"OOB write" pairing as
    unverified.

## Mechanism

!!! note
    CAKE (Common Applications Kept Enhanced, `net/sched/sch_cake.c`) can act as
    an ACK filter: to decide whether a TCP pure-ACK is redundant and droppable,
    it parses the packet's TCP header and walks the TCP options. The helpers are
    `cake_get_tcphdr()` (locate/validate the TCP header), `cake_get_tcpopt()`
    (find a specific option), and `cake_tcph_may_drop()` (compare two ACKs'
    options).

    The option walker advances through the options area using each option's
    self-declared length byte. The bug is a missing lower-bound check:

    - When an option's remaining declared `length` is `1`, the loop still enters
      the body, reads one byte (the opcode), and — if the opcode is neither
      `TCPOPT_EOL` nor `TCPOPT_NOP` — reads **one more byte** (the length field)
      to advance. That second read steps past the declared 1-byte option and
      can read **out of bounds** of the options buffer.

    - Relatedly, `cake_get_tcphdr()` did not validate the TCP data-offset
      (`doff`). With `doff < 5`, CAKE would treat bytes that are not actually a
      TCP header as one, parsing arbitrary trailing packet/skb memory as
      options — again reading past the intended bounds.

    The invariant being violated is simple: **never dereference an option byte
    you have not first proven lies within the remaining option length / within
    the header bounded by a validated `doff`.** Because CAKE is a queueing
    discipline applied to traffic an unprivileged process can generate (and is
    attachable in a network namespace where unprivileged users hold
    `CAP_NET_ADMIN`), the parser runs on attacker-shaped packets, turning a
    parsing slip into a reachable kernel OOB.

## Walkthrough

The bug is exercised by attaching CAKE with ACK filtering and feeding it
crafted TCP segments whose option area / `doff` are malformed.

1. From a user+network namespace (unprivileged users get `CAP_NET_ADMIN` inside
   their own netns), attach CAKE with the ACK filter enabled:

```sh
unshare -Urn   # new user+net namespace, root-in-ns
ip link set lo up
tc qdisc add dev lo root cake ack-filter
```

2. Generate TCP traffic whose TCP header is malformed so the parser is driven
   past the option bounds:

```text
- Set the TCP data offset (doff) to < 5 so cake_get_tcphdr() accepts a
  too-short / non-header region, OR
- Emit a TCP segment whose final option declares length == 1 with a
  non-EOL/non-NOP opcode, so cake_tcph_may_drop()/cake_get_tcpopt() reads
  one byte beyond the option area.
```

   In practice this is done with a raw socket / packet socket (or scapy)
   crafting the bytes directly, then sending through the CAKE-attached device so
   `cake_ack_filter()` parses them.

3. Observe the out-of-bounds access. On a `KASAN` kernel the read past the skb
   linear/option region is reported:

```text
BUG: KASAN: slab-out-of-bounds in cake_tcph_may_drop+...
Read of size 1 at addr ffff8881... by task ...
 cake_tcph_may_drop
 cake_ack_filter
 cake_enqueue
```

??? example "The upstream fix"
    The fix ("sch_cake: Fix out of bounds when parsing TCP options and header",
    upstream commit `8b71e35df15a` / backported as CVE-2021-47243) adds a
    `doff` validation in `cake_get_tcphdr()` so a `doff < 5` header is rejected
    rather than parsed as garbage, and adds a length check before reading the
    extra option byte in the walker. It is modeled on the analogous TCP-input
    fix commit `9609dad263f8` ("ipv4: tcp_input: fix stack out of bounds when
    parsing TCP options"). The bug was introduced with the ACK-filter feature,
    commit `8b7138814f29` ("sch_cake: Add optional ACK filter").

## Detection

- `KASAN`/`KFENCE` builds catch the OOB directly in `cake_tcph_may_drop` /
  `cake_get_tcpopt` during fuzzing or test.
- At runtime, unexpected `tc qdisc ... cake ack-filter` on hosts that do not use
  CAKE, especially created inside short-lived unprivileged network namespaces,
  is a reasonable hunting signal for attempts to reach niche net/sched parsers.

## Mitigation

- Patch to a kernel containing the `sch_cake` doff/option-length fix
  (CVE-2021-47243). For the *taprio* issue named in the title, patch
  CVE-2024-36974 ("always validate TCA_TAPRIO_ATTR_PRIOMAP").
- Reduce attack surface: set `kernel.unprivileged_userns_clone=0` (or the
  equivalent sysctl) so unprivileged users cannot obtain `CAP_NET_ADMIN` in a
  fresh netns and attach arbitrary qdiscs.
- Where CAKE/ACK-filtering is not needed, do not load/attach it.

## References

- [NVD - CVE-2024-36974 (taprio; for the titled CVE)](https://nvd.nist.gov/vuln/detail/CVE-2024-36974)
- [Red Hat Bugzilla - CVE-2021-47243: sch_cake: Fix out of bounds when parsing TCP options and header](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2021-47243)
- [NVD - CVE-2021-47243](https://nvd.nist.gov/vuln/detail/CVE-2021-47243)
- [LKML - [PATCH 5.10] sch_cake: Fix out of bounds when parsing TCP options and header](https://lkml.rescloud.iu.edu/2106.2/05501.html)
