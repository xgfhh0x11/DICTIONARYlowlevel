# perf_event cross-CPU allocation race (CVE-2023-31248)

> `nft_chain_lookup_byid()` in nftables never checks whether the chain it returns is still active, so a rule can hold a reference to a freed `nft_chain` — a use-after-free driven, and reliably reclaimed, with a cross-CPU allocation race.

## Mechanism

CVE-2023-31248 is an n-day use-after-free in the Linux `nf_tables` subsystem (reported by Mingi Cho). The "cross-CPU allocation" framing comes from the Theori/Mingi Cho & Wongi Lee research *Utilizing Cross-CPU Allocation to Exploit Preempt-Disabled Linux Kernel*, which uses this bug as the case study for reclaiming a freed object even when the free/reuse window runs in a preempt-disabled section.

!!! note
    The invariant nftables must enforce is: **a lookup must only return objects that are still active in the current generation** (validated via `nft_active_genmask` / the genmask). `nft_chain_lookup_byid()` walks pending transactions to resolve a chain referenced by `NFTA_VERDICT_CHAIN_ID`, but it **omits the genmask/active check**. So inside a single batch you can delete a chain *and* create a rule whose `NFT_JUMP`/`NFT_GOTO` verdict references that same (now-inactive) chain by ID. `nft_verdict_init()` accepts it and bumps `chain->use`, keeping a live reference to a chain that is on its way to being destroyed — a use-after-free once the chain memory is freed and reclaimed.

The cross-CPU angle matters because the reclaim race can be tightened by forcing the vulnerable allocation and the spray object onto the same per-CPU slab freelist from *different* CPUs, beating preempt-disabled critical sections that otherwise make the window hard to hit.

## Walkthrough

`struct nft_chain` is allocated by `kzalloc()` in `nf_tables_addchain()` and lands in `kmalloc-cg-128`. The exploit drives the missing-check path:

```text
1. Batch A: add table+chain; add a chain C; in the SAME batch, delete C and
   add a rule R in a base chain whose verdict is NFT_GOTO/NFT_JUMP with
   NFTA_VERDICT_CHAIN_ID = C's id.
     -> nft_chain_lookup_byid() returns the inactive C; chain->use is bumped.
2. Free C's backing memory (drive the transaction so the inactive chain is
   destroyed / freed) while R still references it -> dangling nft_chain.
3. Reclaim the freed kmalloc-cg-128 slot by spraying controlled objects
   (e.g. msg_msg) — cross-CPU allocation lands the spray on the freed slot.
4. Fake the chain's rule list / nft_expr / nft_expr_ops so that
   nft_chain_validate() dereferences attacker data and calls a controlled
   expression ->validate callback.
```

??? example "Privilege escalation tail"
    With control of an expression `ops->validate` (or equivalent function pointer reached through the fake chain), the exploit pivots to a ROP chain calling `prepare_kernel_cred(0)` then `commit_creds()`, granting root. The bug requires `CAP_NET_ADMIN` in *some* user/network namespace, which unprivileged users can obtain via `unshare(CLONE_NEWUSER|CLONE_NEWNET)`.

!!! warning
    Exploitation requires unprivileged user-namespace creation to be allowed (`kernel.unprivileged_userns_clone=1` or distro default). Disabling it removes the primary local attack surface.

## Detection

- Audit nftables batches that delete a chain and reference it by ID in the same transaction.
- `WARN_ON(chain->use > 0)` firing in `nf_tables_chain_destroy()` is a signal of reference-count anomalies.

## Mitigation

- Patched by adding the active/genmask check in `nft_chain_lookup_byid()` (fixed in stable; ≥ 6.2.y backports).
- Restrict unprivileged user namespaces; deploy CONFIG_SLAB_FREELIST_RANDOM/HARDENED and kmalloc-cg cache separation to make cross-CPU reclaim less reliable.

## References

- [StarLabs — nftables Adventures: bug hunting and n-day exploitation (CVE-2023-31248)](https://starlabs.sg/blog/2023/09-nftables-adventures-bug-hunting-and-n-day-exploitation/)
- [Red Hat Bugzilla — CVE-2023-31248 (nft_chain_lookup_byid UAF)](https://bugzilla.redhat.com/show_bug.cgi?id=2220893)
