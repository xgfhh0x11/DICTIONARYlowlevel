# AF_PACKET fanout UAF (CVE-2021-22600)

> A double-free in `packet_set_ring()` when a packet-ring teardown frees `rx_owner_map` without a paired `pg_vec`, exploitable for local privilege escalation.

## Mechanism

!!! note "Root cause: an unconditional bitmap free paired with a conditional ring free"
    `AF_PACKET` sockets back their `TPACKET` mmap ring with a page-vector
    (`pg_vec`). For `TPACKET_V3`, the kernel also tracks per-frame ownership with a
    bitmap, `rx_owner_map`. The invariant the code is *supposed* to hold is that
    `rx_owner_map` is allocated **only** alongside a `pg_vec`, and the two are
    swapped in and out of the ring together as a unit.

    The bug breaks that invariant on the teardown path: `rx_owner_map` was freed
    unconditionally, while `free_pg_vec()` was guarded by `if (pg_vec)`. When a user
    issues a `PACKET_RX_RING` request that allocates *no* ring (`tp_block_nr == 0`,
    so `pg_vec == NULL`) — for example while toggling versions — the swap leaves a
    stale `rx_owner_map` pointer that is then freed again on a subsequent operation.
    The result is a double-free (CWE-415) of a kernel heap object whose size and
    contents the attacker partially controls, the classic precondition for a
    [use-after-free](../primitive/use-after-free.md)-style heap-grooming escalation.

## Walkthrough

The vulnerable code lives in `packet_set_ring()` in `net/packet/af_packet.c`. After
the new and old ring state are swapped, the old resources are released. The
pre-patch cleanup freed the bitmap regardless of whether a page-vector existed:

```c
/* vulnerable: rx_owner_map freed even when pg_vec == NULL */
bitmap_free(rx_owner_map);
if (pg_vec)
        free_pg_vec(pg_vec, order, req->tp_block_nr);
```

Because `rx_owner_map` and `pg_vec` are swapped together, a `NULL` `pg_vec` means
no bitmap was ever paired with this ring on this path — yet `bitmap_free()` runs
anyway, releasing a pointer that still belongs to a live ring (or releasing it a
second time). Upstream commit `ec6af094ea28` (*"net/packet: rx_owner_map depends on
pg_vec"*) ties the two frees together so the bitmap is only freed when the ring it
belongs to is also being freed:

??? example "Patched teardown in packet_set_ring()"
    ```c
    /* fixed: bitmap freed only alongside its page-vector */
    if (pg_vec) {
            bitmap_free(rx_owner_map);
            free_pg_vec(pg_vec, order, req->tp_block_nr);
    }
    ```

!!! warning "Reachable by any unprivileged local user"
    Unlike the older `CAP_NET_RAW`-gated `AF_PACKET` bugs, this path is reachable
    by ordinary `setsockopt(PACKET_RX_RING)` sequences from a local user, which is
    why it was added to CISA's Known Exploited Vulnerabilities catalog. Observable
    behavior on an unpatched kernel ranges from a KASAN double-free splat to silent
    heap corruption that a follow-on spray converts into a controlled write.

## Detection

- **KASAN / SLUB_DEBUG**: a `BUG: KASAN: double-free or invalid-free in
  bitmap_free` (or `packet_set_ring`) splat with a free stack pointing at
  `af_packet.c` is the highest-fidelity signal on a debug kernel.
- **Syscall telemetry (auditd/EDR)**: look for processes that open
  `socket(AF_PACKET, …)` and then perform rapid `setsockopt` calls cycling
  `PACKET_VERSION` (toggling to/from `TPACKET_V3`) and `PACKET_RX_RING` with
  `tp_block_nr == 0` interleaved with non-zero requests. Repeated
  ring-setup/teardown loops on a single packet socket are anomalous for normal
  applications.
- **Heap-spray companions**: corruption is usually weaponized with adjacent
  object sprays (see [sk-buff spray](sk-buff-spray.md) and
  [universal heap spray](universal-heap-spray.md)); an EDR may observe
  the spray pattern (mass `sendmsg`/`msgsnd`/keyring allocations) more readily
  than the free itself.
- **Crash signature**: on production kernels a triggered double-free often surfaces
  as a `general protection fault` or list-corruption oops inside the SLUB allocator.

## Mitigation

- **Upstream fix**: commit
  [`ec6af094ea28f0f2dda1a6a33b14cd57e36a9755`](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=ec6af094ea28f0f2dda1a6a33b14cd57e36a9755)
  — backported across stable trees. Apply your distro's patched kernel.
- **Attack-surface reduction**: restrict creation of packet sockets. If a workload
  does not need raw packet access, deny `AF_PACKET` via seccomp filtering of the
  `socket()` syscall (block `domain == AF_PACKET`), an LSM, or systemd's
  `RestrictAddressFamilies=` directive.
- **Defense-in-depth**: enable `CONFIG_SLAB_FREELIST_HARDENED` and
  `CONFIG_INIT_ON_FREE_DEFAULT_ON` to make freelist corruption and double-free
  exploitation harder, and `kernel.unprivileged_bpf_disabled` / general LPE
  hardening as part of the same posture.

## References

- [NVD: CVE-2021-22600](https://nvd.nist.gov/vuln/detail/CVE-2021-22600)
- [Upstream fix commit ec6af094ea28](https://git.kernel.org/pub/scm/linux/kernel/git/torvalds/linux.git/commit/?id=ec6af094ea28f0f2dda1a6a33b14cd57e36a9755)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
