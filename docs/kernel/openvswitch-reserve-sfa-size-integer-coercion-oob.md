# openvswitch reserve_sfa_size integer coercion OOB (CVE-2022-2639)

> An integer coercion error in Open vSwitch's `reserve_sfa_size()` lets a sufficiently large action list skip the `-EMSGSIZE` rejection, so the kernel writes flow actions out of bounds of the `sw_flow_actions` buffer.

## Mechanism

!!! note "Why the size check fails to reject oversized action lists"
    Open vSwitch represents the parsed action list of a flow as a
    variable-length `struct sw_flow_actions` whose `actions[]` array grows
    as actions are copied in from a netlink message. Before appending a new
    action, the kernel calls `reserve_sfa_size()` to make sure the buffer
    is large enough, growing (reallocating) it if needed. The intended
    invariant is: **the total reserved size must never exceed
    `MAX_ACTIONS_BUFSIZE`** (the hard cap on a flow's action buffer), and if
    a request would exceed it the function must return `-EMSGSIZE` so the
    caller aborts.

    The bug is in how the new size is computed and compared. Conceptually:

    ```c
    static struct nlattr *reserve_sfa_size(struct sw_flow_actions **sfa,
                                           int attr_len, bool log)
    {
        struct sw_flow_actions *acts;
        int new_acts_size;
        size_t req_size = NLA_ALIGN(attr_len);
        int next_offset = offsetof(struct sw_flow_actions, actions) +
                          (*sfa)->actions_len;

        if (req_size <= (ksize(*sfa) - next_offset))
            goto out;                 /* fits in current allocation */

        new_acts_size = max(next_offset + req_size, ksize(*sfa) * 2);

        if (new_acts_size > MAX_ACTIONS_BUFSIZE) {
            /* INTENDED: reject. But the path here mis-handles the case */
            if ((MAX_ACTIONS_BUFSIZE - next_offset) < req_size)
                return ERR_PTR(-EMSGSIZE);
            new_acts_size = MAX_ACTIONS_BUFSIZE;
        }
        ...
    }
    ```

    The two operands `next_offset` and `req_size` are mixed `int`/`size_t`.
    When the running `next_offset` (driven by `actions_len`) is already
    close to `MAX_ACTIONS_BUFSIZE`, the subtraction
    `MAX_ACTIONS_BUFSIZE - next_offset` underflows / is coerced such that the
    `< req_size` guard does **not** trigger. Instead of returning
    `-EMSGSIZE`, the function clamps `new_acts_size = MAX_ACTIONS_BUFSIZE`
    and proceeds — but the buffer is now too small to hold the new action at
    `next_offset`. The subsequent copy of the action data therefore writes
    **past the end of the allocated `sw_flow_actions`**, a controlled
    out-of-bounds heap write whose contents (the action bytes) and length are
    attacker-influenced.

## Walkthrough

The trigger path is reachable by any context that can program OVS
datapath flows over the OVS netlink family. With unprivileged user
namespaces, an attacker can obtain `CAP_NET_ADMIN` in a namespace and talk
to the `ovs_datapath` Generic Netlink family.

```c
/* 1. Open a generic-netlink socket and resolve the ovs_datapath family */
int s = socket(AF_NETLINK, SOCK_RAW, NETLINK_GENERIC);

/* 2. Create a datapath + a flow whose action list is built from MANY
 *    small actions so actions_len marches up toward MAX_ACTIONS_BUFSIZE. */

/* 3. Append one final action whose req_size, combined with the near-cap
 *    next_offset, lands in the mishandled branch of reserve_sfa_size().   */
```

The practical recipe (from the Red Hat analysis): emit a flow with a
**sufficiently large number of actions**. Each action bumps `actions_len`
(hence `next_offset`); once `next_offset` is large enough that
`MAX_ACTIONS_BUFSIZE - next_offset` no longer exceeds the next `req_size`,
`reserve_sfa_size()` returns a buffer that is reported as big enough but is
not, and `copy_action()` writes out of bounds.

!!! warning "Impact"
    The result is a slab out-of-bounds write of controlled bytes. Red Hat
    rates it as local privilege escalation (or at minimum a crash). The
    out-of-bounds write into an adjacent slab object is the foundation a
    real exploit builds on (corrupting a neighbouring object's pointer or
    length field), following the same playbook as other slab-OOB LPEs.

??? example "Upstream fix"
    Fixed by commit `cefa91b2332d7009bc0be5d951d6cbbf349f90f8`
    ("openvswitch: fix OOB access in reserve_sfa_size()"), which corrects
    the size comparison so an over-cap request is reliably rejected with
    `-EMSGSIZE`. The fix shipped in Linux 5.18 and was backported across
    stable and enterprise kernels.

## Detection

- Unexpected SLUB/SLAB redzone or freelist-corruption splats originating in
  `ovs_nla_copy_actions` / `reserve_sfa_size` / `copy_action`.
- Unprivileged processes creating OVS datapaths and programming flows with
  unusually long action lists is anomalous on most hosts.

## Mitigation

- Apply the upstream fix; the corrected bounds check returns `-EMSGSIZE`.
- Disable unprivileged user namespaces (`kernel.unprivileged_userns_clone=0`)
  or blocklist the `openvswitch` module where it is not needed, removing the
  attack surface for unprivileged users.

## References

- [CVE-2022-2639 — Red Hat Bugzilla #2084479: integer underflow leads to out-of-bounds write in reserve_sfa_size()](https://bugzilla.redhat.com/show_bug.cgi?id=2084479)
- [CVE-2022-2639 — cvedetails](https://www.cvedetails.com/cve/CVE-2022-2639)
- [RHSA-2022:8809 — Red Hat security advisory](https://access.redhat.com/errata/RHSA-2022:8809)
