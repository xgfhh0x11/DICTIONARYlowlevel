# nf_tables catchall abort-path UAF (CVE-2026-23111)

> A single inverted condition in the catchall abort/activate path skips restoring `chain->use`, so each abort permanently decrements the count until a still-referenced chain is freed — "one character" away from root.

## Mechanism

!!! note
    On the abort path, nf_tables must re-activate the set elements it was about to
    change, restoring reference counts on the chains those elements point to. The
    invariant: for every `NFT_GOTO`/`NFT_JUMP` verdict element restored, `nft_data_hold()`
    must bump the target chain's `chain->use`. An inverted condition on the *catchall*
    element makes the code skip exactly those elements.

Per the public reproduction, `nft_map_catchall_activate()` contains an inverted
`nft_set_elem_active()` test:

```c
/* buggy */
if (!nft_set_elem_active(ext, genmask))
        continue;          /* wrongly skips the active catchall element */
```

Because the active catchall verdict element is skipped, `nft_setelem_data_activate()` →
`nft_data_hold()` is never called to restore `chain->use`. Each abort cycle therefore
permanently decrements `chain->use`; when it reaches zero the chain is freed while
catchall elements still reference it — a use-after-free. The fix removes the single `!`
so the condition matches the non-catchall `nft_mapelem_activate()` path.

## Walkthrough

Conceptual reproduction (FuzzingLabs / Exodus; requires `CONFIG_NF_TABLES` and
unprivileged user namespaces):

1. Build a map/verdict set with a catchall element whose verdict is `NFT_GOTO` to a
   target chain.
2. Repeatedly submit transactions that abort, each cycle leaking one reference off
   `chain->use` due to the skipped restore.
3. When `chain->use` hits zero the chain is freed though still referenced — UAF.

Reported exploitation (FuzzingLabs):

- Reallocate the freed `nft_chain`, place controlled data at its `name` field.
- Leak the kernel base via a `seq_operations` spray, then a heap address.
- Hijack control flow through `nft_chain_validate()`, which walks each rule's
  expressions and calls `expr->ops->validate` (a function pointer); redirect it using
  fake structures built in `msg_msg-2k` slab memory, stack-pivot into a ROP chain, and
  overwrite `modprobe_path` / disable SELinux for root.

!!! warning
    Discovered by Oliver Sieber (Exodus Intelligence) with independent reproduction by
    FuzzingLabs; patched 2026-02-05. The fix commit `8fdb05de0e2db89d8f56144c60ab784812e8c3b7`
    is reported by FuzzingLabs and treated as single-sourced.

## Detection

- KASAN use-after-free rooted in `nft_chain_validate()` / chain destroy after repeated
  transaction aborts.
- A process that loops abort transactions over a catchall-verdict map is anomalous.

## Mitigation

- Apply distro updates (Ubuntu 22.04/24.04/25.10, Debian Bullseye/Bookworm/Trixie,
  RHEL 10, Amazon Linux, SUSE all issued advisories).
- Disable unprivileged user namespaces to remove the `CAP_NET_ADMIN`-in-netns reach.

## References

- [Reproducing CVE-2026-23111: How One Character Can Change Everything (FuzzingLabs)](https://fuzzinglabs.com/repro-cve-2026-23111/)
- [CVE-2026-23111: Linux nf_tables Flaw Enables Root Exploits (Security Affairs)](https://securityaffairs.com/193352/hacking/cve-2026-23111-linux-nf_tables-flaw-enables-root-exploits.html)
