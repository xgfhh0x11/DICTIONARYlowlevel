# netfilter nf_tables 0x0000 OOB write (CVE-2025-37752)

> A `qlen` underflow in the SFQ qdisc (reached through tc/netfilter classful queueing) writes a 2-byte `0x0000` value ~262 KB out of bounds, pivoting to a page use-after-free and root.

## Mechanism

!!! note
    CVE-2025-37752 is filed under the netfilter/nf_tables family in this wave, but
    the primary sources (NVD, the kernel CVE record, and the researcher writeup)
    place the bug in the **packet scheduler** — `net/sched/sch_sfq.c`, the Stochastic
    Fairness Queueing (SFQ) qdisc. The invariant it violates is simple: the per-qdisc
    backlog counter `qlen` must never be decremented below zero.

SFQ validates the configured `limit` insufficiently:

```c
q->limit = min_t(u32, ctl->limit, q->maxdepth * q->maxflows);
```

A `limit` of `1` is reachable (e.g. `maxdepth = 1`, `maxflows = 1`). The kernel record
states the core problem: *"It is not sufficient to directly validate the limit on the
data that the user passes as it can be updated based on how the other parameters are
changed."* When SFQ runs as the child of a TBF (Token Bucket Filter) qdisc with
`limit = 1` and packets are bursted, a chain of TBF↔SFQ enqueue/dequeue interactions
decrements `qlen` from zero in `sfq_dec()`. The underflowed `qlen` is then used as an
index into the `dep` array inside `sfq_link()`, writing a 16-bit `0x0000` roughly
262,636 bytes past the allocation.

!!! warning
    The write value and offset are not attacker-chosen — it is always a 2-byte zero at
    a fixed huge distance. The exploit's craft is in *grooming* a useful victim object
    to land at that offset, not in steering the write.

## Walkthrough

The technique requires `CONFIG_NET_SCH_SFQ` and `CONFIG_USER_NS`; it was demonstrated on
6.6.84 / 6.6.86.

Conceptual reproduction (illustrative, from the public writeup):

```sh
# unprivileged user namespace gives CAP_NET_ADMIN over the new netns
unshare -Urn
# build TBF(limit=1) -> SFQ(limit=1) and burst traffic so SFQ underflows qlen
tc qdisc add dev lo root handle 1: tbf rate 1kbit burst 1b limit 1
tc qdisc add dev lo parent 1: handle 2: sfq limit 1
```

The exploitation chain reported by Syst3m Failure:

1. Spray `sfq_slots` so the corrupted structure survives `qdisc_bstats_update()`
   (objects in **kmalloc-64**).
2. Reconfigure TBF (rate / overhead) to avoid a type-confused skb dequeue path.
3. Target the `pipe->files`-adjacent field of a `pipe_inode_info`-related object in
   **kmalloc-cg-192**; the OOB `0x0000` corrupts it to trigger a **page use-after-free**.
4. Reclaim the freed page with `signalfd` file objects, yielding arbitrary read/write.
5. Swap credentials to get root.

??? example "Fix (per researcher writeup)"
    Two commits address it: `8c0cea59d40cf6dd13c2950437631dd614fbade6` introduces a
    temporary processing area, and `b3bf8f63e6179076b57c9de660c9f80b5abefe70` moves the
    `limit` check to the end of the function so derived parameters are validated after
    they are finalized.

## Detection

- KASAN immediately flags the OOB store in `sfq_link()` on a debug kernel.
- Telemetry: an unprivileged process creating a TBF→SFQ stack with `limit=1` via
  `tc` (RTM_NEWQDISC over rtnetlink) inside a fresh user namespace is anomalous.

## Mitigation

- Patched kernels validate the SFQ limit after dependent parameters settle.
- Disabling unprivileged user namespaces (`kernel.unprivileged_userns_clone=0` /
  `user.max_user_namespaces=0`) removes the `CAP_NET_ADMIN`-in-netns reach.

## References

- [CVE-2025-37752 Detail — NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-37752)
- [Two Bytes Of Madness: Pwning The Linux Kernel With A 0x0000 Written 262636 Bytes Out-Of-Bounds — Syst3m Failure](https://syst3mfailure.io/two-bytes-of-madness/)
