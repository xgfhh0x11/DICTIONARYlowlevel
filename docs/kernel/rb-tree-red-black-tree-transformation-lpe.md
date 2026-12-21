# RB-tree red-black tree transformation LPE (CVE-2025-38001)

> A reentrant HFSC enqueue inserts the same class into the scheduler's red-black "eligible tree" twice, corrupting the rbtree so that a later rotation/erase copies a page pointer into a victim node — turning a double-insertion into a page use-after-free and root.

## Mechanism

!!! note
    **Why it works:** the HFSC (Hierarchical Fair Service Curve) qdisc keeps a per-class node `el_node` inside a red-black tree, the *eligible tree* (eltree). The enqueue path guards insertion with `if (first && !cl->cl_nactive)`. But `cl_nactive` is only incremented by `init_vf()` (the fair-service-curve path), while `init_ed()` (the **realtime** service-curve / `HFSC_RSC` path) inserts into the eltree *without* touching `cl_nactive`. When a leaf NETEM qdisc duplicates a packet, it re-enters the root qdisc's `enqueue` for the *same* class. With `HFSC_RSC` set, the guard passes both times, so the same `rb_node` is linked into the eltree **twice**, creating a cycle/duplicate-parent in a structure whose invariants (single parent, acyclic, color balance) the rebalancing code blindly trusts.

The red-black tree is "transformative": insert, update, and erase all perform rotations that *copy and overwrite child/parent pointers* to restore balance. Once two tree nodes alias the same object (or the tree is otherwise inconsistent), those pointer copies can be steered to write an attacker-influenced address into an unrelated node — a powerful data-only primitive built entirely out of legitimate rbtree rebalancing.

## Walkthrough

The class object is `struct hfsc_class` (~752 bytes, **kmalloc-1k**), with a `Qdisc *qsched`/leaf pointer near offset 0x50 and `struct rb_node el_node` near offset 0xa0.

Set up an HFSC root with a realtime (`rsc`) class, a NETEM leaf with duplication, and a TBF on top so dequeue is throttled (prevents the infinite loop from firing before the heap is groomed):

```bash
# HFSC root with a realtime-curve class (HFSC_RSC)
tc qdisc add dev lo root handle 1: hfsc default 1
tc class add dev lo parent 1: classid 1:1 hfsc rt m1 0 d 0 m2 100Mbit

# NETEM leaf that DUPLICATES packets -> reentrant enqueue of the same class
tc qdisc add dev lo parent 1:1 handle 2: netem duplicate 100%
```

The reentrant call stack: NETEM's duplicate path re-invokes the root `hfsc_enqueue()` for the same class before the first enqueue unwinds, so this fires twice:

```c
/* net/sched/sch_hfsc.c, vulnerable guard */
if (first && !cl->cl_nactive)   /* cl_nactive untouched on the RSC path */
    init_ed(cl, len);           /* inserts cl->el_node into the eltree */
```

Because `init_ed()` (RSC) never bumps `cl_nactive`, the second pass re-runs `init_ed()` and links `el_node` into the eltree a second time.

!!! warning
    Without throttling, the corrupted tree makes `eltree_get_mindl()` / `hfsc_dequeue()` chase a cyclic `rb_left` chain forever (CWE-835, the *infinite loop* half of the CVE). The TBF-on-top trick suppresses dequeue so the exploit can groom instead of hanging.

The kernelCTF exploit (D3vil / FizzBuzz101 = William Liu, with Savino Dicanosa) turns the corrupted tree into an **rbtree pointer-copy primitive** in three phases driven by `tc class change` / packet sends:

??? example "Three-phase rbtree pointer-copy -> page-UAF"
    1. **Insert** — send packets to the class so its address is linked into the corrupted eltree and leaks into user-controlled spray pages (AF_PACKET `pgv` page vectors).
    2. **Update** — `tc class change` triggers a rebalance/rotation that swaps in a forged "grandparent" node pointing ~0x10 bytes before a target `pgv` page-vector entry.
    3. **Remove** — deleting the class makes the erase-rebalance **copy a page pointer** from the corrupted class into the target page vector. Now the same `struct page` is referenced by two `pgv` structures but carries only one refcount — a classic page-UAF setup.

    From there: unmap the user mappings and close the packet sockets to drive the over-counted page's refcount to zero (freeing a page still aliased by the other `pgv`), reclaim it with a `filp`/`signalfd` allocation, and use signalfd writes to edit the freed page — overwriting `cred` fields to gain root. The team reported a 3.6 s LTS solve.

Targeted builds in the writeup: Linux LTS 6.6.x, COS 105/109, Debian 12.

## Detection

- Unprivileged creation of HFSC classes with realtime curves (`tc ... hfsc rt`) stacked under a NETEM `duplicate` leaf is a strong signal; most workloads never combine these.
- `dmesg` infinite-loop / soft-lockup in `hfsc_dequeue`/`eltree_get_mindl`, or KASAN use-after-free in `net/sched/sch_hfsc.c`.
- Requires `CONFIG_NET_SCH_HFSC` + `CONFIG_NET_SCH_NETEM` and an unprivileged user net namespace (`tc` inside a userns) to reach the surface.

## Mitigation

Fixed by commit **`2f2190ce4ca9` / `ac9fe7dd8e73`** "net_sched: hfsc: Address reentrant enqueue adding class to eltree twice" (Pedro Tammela). The fix replaces the `cl_nactive`-only check with a helper that also tests eltree membership directly:

```c
static bool cl_in_el_or_vttree(struct hfsc_class *cl)
{
    return ((cl->cl_flags & HFSC_FSC) && cl->cl_nactive) ||
           ((cl->cl_flags & HFSC_RSC) && !RB_EMPTY_NODE(&cl->el_node));
}
/* enqueue: */
if (first && !cl_in_el_or_vttree(cl))
    ...
```

Now the `HFSC_RSC` path checks `RB_EMPTY_NODE(&cl->el_node)`, so a class already in the eltree is never inserted twice. Defense-in-depth: disable unprivileged user namespaces (`kernel.unprivileged_userns_clone=0`) to remove unprivileged `tc` access to the qdisc surface.

## References

- [CVE-2025-38001 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2025-38001)
- [rbtree family drama: CVE-2025-38001 writeup (syst3mfailure.io)](https://syst3mfailure.io/rbtree-family-drama/)
- [net_sched: hfsc: Address reentrant enqueue adding class to eltree twice (kernel commit)](https://github.com/torvalds/linux/commit/2f2190ce4ca972051cac6a8d7937448f8cb9673c)
