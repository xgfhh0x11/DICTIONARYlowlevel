# nf_tables one-character privesc (CVE-2026-23111)

> A single inverted `!` in `nft_map_catchall_activate()` makes the transaction-abort path skip the catchall map elements it should re-activate, leaking `chain->use` references until the chain can be freed while verdict elements still point at it — a use-after-free privesc.

## Mechanism

nf_tables applies configuration changes as a **transaction**: a batch is `prepare`d, then either `commit`ted or `abort`ed. To keep reference counts balanced, the abort path must *undo* the deactivations done during prepare. For a verdict map element holding `NFT_JUMP`/`NFT_GOTO` to a chain, "active" means the chain's `chain->use` refcount is being held via `nft_data_hold()`; abort must re-establish that hold for any element it deactivated.

!!! note
    The invariant is "abort restores exactly the references prepare removed." `nft_map_catchall_activate()` walked catchall (wildcard `* :`) map elements with an inverted active-check — effectively `if (!nft_set_elem_active(ext, genmask)) continue;` where the non-catchall sibling `nft_mapelem_activate()` had the *correct* polarity. With the `!`, the function processes elements that are already fine and **skips** the inactive ones that actually needed re-activation, so `nft_setelem_data_activate()` / `nft_data_hold()` never runs for the catchall element. Each aborted transaction therefore permanently *decrements* `chain->use` by one without ever restoring it. Drive enough aborts and `chain->use` reaches zero; now `DELCHAIN` believes the chain is unreferenced, succeeds, and frees it — while the still-present catchall verdict element keeps pointing at the freed chain. That dangling reference is the UAF. The fix removes the single negation so catchall and non-catchall activation agree.

## Walkthrough

The trigger uses only unprivileged-namespace nftables operations; the refcount is bled down one abort at a time.

```c
// setup: a verdict map with a CATCHALL element  { * : goto target_chain }
add_table(); add_chain("target");
add_verdict_map_catchall(goto="target");   // holds chain->use

// bleed: repeat an operation that ABORTS the transaction touching the map.
// each abort runs nft_map_catchall_activate() with the inverted check
// -> the catchall element is skipped -> chain->use-- and never restored
for (i = 0; i < N; i++)
    trigger_aborting_batch_on_map();        // chain->use decreases each time

// free: once chain->use == 0, the chain looks unreferenced
del_chain("target");                        // frees chain; catchall elem still refs it -> UAF
```

??? example "Escalation to root (Exodus Intelligence)"
    The dangling chain object is a classic kmalloc UAF: reclaim the freed `nft_chain` with a controllable spray object, forge fields to leak a kernel pointer (KASLR defeat) and then to hijack control flow or pivot to a data-only `modprobe_path`/`cred` overwrite. Public results report **>99% reliability on idle systems** and **~80% under heavy load**, across Debian Bookworm/Trixie and Ubuntu 22.04/24.04 LTS. The bug was found by Exodus Intelligence researcher Oliver Sieber (early 2025); a public exploit followed the February 2026 patch.

!!! warning
    Nothing about the bug is exotic at the C level — it is a polarity typo. The danger is that the off-by-a-character refcount leak is silent: each abort looks like a benign failed command, so the chain refcount can be driven to zero without any obvious error before the UAF is armed.

## Detection

KASAN reports a use-after-free on an `nft_chain` reached from a verdict-map element during chain teardown after repeated transaction aborts. A `chain->use` underflow / suspiciously decreasing chain refcount across aborts is the behavioral signature.

## Mitigation

Requires local access with `CONFIG_USER_NS` + `CONFIG_NF_TABLES` (both default on most distros) — disabling unprivileged user namespaces (`user.max_user_namespaces=0`) removes the unprivileged trigger. The real fix is the upstream commit that deletes the negation in `nft_map_catchall_activate()` (patched February 5, 2026); update to a corrected kernel.

## References

- [Reproducing CVE-2026-23111: How One Character Can Change Everything (FuzzingLabs)](https://fuzzinglabs.com/repro-cve-2026-23111/)
- [CVE-2026-23111: Linux nf_tables flaw enables root exploits (Security Affairs)](https://securityaffairs.com/193352/hacking/cve-2026-23111-linux-nf_tables-flaw-enables-root-exploits.html)
