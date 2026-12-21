# netfilter ipset range-check bypass (CVE-2024-53141)

> A missing range check in `bitmap_ip_uadt()` lets a CIDR-derived `ip` fall **below** `map->first_ip`, so `ip_to_id()` computes a negative bitmap index and `set_bit()` writes out-of-bounds into the `kmalloc`'d `map->members` bitmap — a controllable kernel heap OOB write reachable with `CAP_NET_ADMIN`.

## Mechanism

!!! note
    An `ipset` of type `bitmap:ip` allocates a fixed-size membership bitmap sized for the
    `[first_ip, last_ip]` range chosen at creation:

    ```c
    map = ip_set_alloc(sizeof(*map) + elements * set->dsize);  /* kmalloc */
    /* map->members is the bitmap; map->first_ip / map->last_ip / map->elements / map->hosts */
    ```

    Every add/del computes a bit index from an IP and flips it:

    ```c
    static u32 ip_to_id(const struct bitmap_ip *m, u32 ip) {
        return ((ip & ip_set_hostmask(m->netmask)) - m->first_ip) / m->hosts;
    }
    /* later: set_bit(e->id, map->members);  (or test_and_set_bit) */
    ```

    The **invariant** is that `first_ip <= ip <= last_ip`, which keeps `id` within
    `[0, elements)`. `bitmap_ip_uadt()` is supposed to enforce it on every code path. The
    bug: when the user supplies `IPSET_ATTR_CIDR` *without* `IPSET_ATTR_IP_TO`, the CIDR is
    expanded by `ip_set_mask_from_to()`:

    ```c
    #define ip_set_mask_from_to(from, to, cidr) do { \
        from &= ip_set_hostmask(cidr);               \
        to   = from | ~ip_set_hostmask(cidr);        \
    } while (0)
    ```

    Masking can **lower** `from` (the working `ip`) below its original value — and below
    `map->first_ip`. The pre-fix code only validated `if (ip_to > map->last_ip)` and only
    checked `ip < map->first_ip` *inside* the `if (ip > ip_to) { swap(...); }` branch,
    which is not taken on the CIDR path. So `ip < first_ip` slips through. In `ip_to_id()`
    the unsigned subtraction `(ip - m->first_ip)` underflows to a huge value, dividing to a
    large/negative `id`, and `set_bit(id, map->members)` writes **out of bounds** of the
    bitmap allocation — a heap OOB write whose offset is influenced by attacker-chosen IP
    and CIDR.

    Affected: Linux ≥ 2.6.39, fixed in 4.19.325 / 6.6.64 / 6.11.11 / 6.12.2
    (commit `35f56c554eb1b56b77b3cf197a6b00922d49033d`). CVSS 7.8.

## Walkthrough

The vulnerable path is reachable via `ip set` (netlink `IPSET_CMD_ADD`) once you hold
`CAP_NET_ADMIN` — obtainable unprivileged inside a user+net namespace.

**1. Create a small bitmap:ip set** so the `members` allocation is tiny and easy to overflow
past:

```sh
# unshare -Urn  ; then:
ipset create myset bitmap:ip range 10.0.0.0/24
# first_ip = 10.0.0.0, last_ip = 10.0.0.255  -> small members bitmap
```

**2. Add an element by CIDR with no IP_TO**, choosing a CIDR/IP whose masked base drops
below `first_ip`:

```sh
# CIDR widens/shifts the base below 10.0.0.0 -> ip < map->first_ip
ipset add myset 10.0.0.0/8
# bitmap_ip_uadt: IP_TO absent, CIDR present
#   ip_set_mask_from_to(ip, ip_to, 8)  => ip = 10.0.0.0 & /8 = 10.0.0.0
#   (craft range/CIDR so masked ip < first_ip; ip_to <= last_ip dodges the only check)
```

The intended attack supplies a set range and an add CIDR such that the masked base IP is
strictly less than `map->first_ip` while `ip_to` stays `<= map->last_ip`, so the lone
`ip_to > map->last_ip` guard passes and the underflowing index reaches `set_bit`.

**3. Resulting primitive.** `ip_to_id()` underflow yields a large index; the loop

```c
for (; !before(ip_to, ip); ip += map->hosts) {
    e.id = ip_to_id(map, ip);
    ret = adtfn(set, &e, &ext, &ext, flags);  /* -> set_bit(e.id, map->members) */
}
```

flips bits far outside `map->members`, corrupting adjacent kmalloc objects. Spraying the
target cache around the bitmap (cache feng shui) turns the OOB `set_bit` into a controlled
single-bit-set on a neighbouring object — e.g. flipping a flag/refcount/pointer LSB on a
victim structure.

!!! warning
    `set_bit` writes a **whole word** at `addr + (id/64)*8` and ORs in one bit — the OOB
    offset is `(id/64)` words past `members`, scaled by the underflowed `id`, so the reach
    is large but the granularity is a single set bit. Exploitation requires grooming the
    word that lands at the corrupted offset, not arbitrary byte control.

**The fix** consolidates the bounds check after all attribute handling:

```c
/* added in 35f56c5 */
if (ip < map->first_ip || ip_to > map->last_ip)
    return -IPSET_ERR_BITMAP_RANGE;
/* removed: the partial check that only ran inside the (ip > ip_to) swap branch */
```

This guarantees both ends are validated regardless of whether the IP_TO or CIDR path was
taken, restoring the `first_ip <= ip <= ip_to <= last_ip` invariant before any `set_bit`.

See [slab grooming](slab-grooming.md) / [kmalloc cache feng shui](kmalloc-cache-feng-shui.md)
for placing a victim at the OOB offset, and
[freelist corruption](freelist-corruption.md) for turning a bit-flip into a usable
corruption.

## Detection

- Loading the patch state: `ip_set_bitmap_ip` `bitmap_ip_uadt` is fixed in the listed
  point releases; check kernel version against 4.19.325 / 6.6.64 / 6.11.11 / 6.12.2.
- Runtime: unprivileged `unshare(CLONE_NEWUSER|CLONE_NEWNET)` followed by
  `IPSET_CMD_CREATE`/`IPSET_CMD_ADD` netlink of type `bitmap:ip`; KASAN flags the OOB
  `set_bit` immediately.

## Mitigation

- Apply the upstream fix (commit `35f56c554eb1b56b77b3cf197a6b00922d49033d`) /
  vendor backport.
- Remove the unprivileged route: `sysctl kernel.unprivileged_userns_clone=0` or seccomp the
  `ipset`/netlink path; unload `ip_set` / `ip_set_bitmap_ip` if unused.
- Build with `CONFIG_KASAN`/`CONFIG_SLUB_DEBUG` in test fleets to catch the OOB `set_bit`.

## References

- [CVE-2024-53141: an OOB Write Vulnerability in Netfilter Ipset (u1f383)](https://u1f383.github.io/linux/2025/01/07/cve-2024-53141-an-oob-write-vulnerability-in-netfilter-ipset.html)
- [netfilter: ipset: add missing range check in bitmap_ip_uadt — commit 35f56c5 (Linux)](https://github.com/torvalds/linux/commit/35f56c554eb1b56b77b3cf197a6b00922d49033d)
- [CVE-2024-53141 — Red Hat Bugzilla 2330763](https://bugzilla.redhat.com/show_bug.cgi?id=2330763)
