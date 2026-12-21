# nf_tables nft_chain/nft_object UAF (CVE-2023-0179)

> Despite the "UAF" label, CVE-2023-0179 is an integer-underflow-driven stack buffer overflow in `nft_payload_copy_vlan()`: a `u8` length wraps and a large `memcpy` overruns the on-stack VLAN scratch buffer, leaking pointers and giving code execution.

## Mechanism

!!! note
    The `nft_payload` expression reconstructs VLAN headers for matching. The invariant is
    that the bytes copied into the on-stack `vlan_ethhdr` scratch buffer must not exceed
    it. An arithmetic error gives the wrong sign to `vlan_hlen` for double-tagged
    packets, underflowing a `u8` length so the copy runs far past the buffer.

In `nft_payload_copy_vlan()` (`net/netfilter/nft_payload.c`), when `offset + len`
crosses the ethernet+VLAN boundary:

```c
/* buggy: + vlan_hlen */
ethlen -= offset + len - VLAN_ETH_HLEN + vlan_hlen;
```

`ethlen` is a `u8`; lacking type promotion, the subtraction wraps toward `0xFF`, and the
inflated length is handed to a `memcpy` that overflows the stack scratch buffer.

!!! warning
    This is a *stack* OOB write driven by integer underflow — not an nft_chain/nft_object
    use-after-free. The slug is retained for stability, but the mechanism above is the
    accurate, source-confirmed bug.

## Walkthrough

The fix flips the sign:

```c
/* fixed: - vlan_hlen */
ethlen -= offset + len - VLAN_ETH_HLEN - vlan_hlen;
```

Conceptual trigger (requires `CONFIG_VLAN_8021Q` and `CAP_NET_ADMIN`, reachable via
user namespaces):

1. Define an `nft_payload` rule reading VLAN header bits at an offset/length that
   crosses the double-tagged boundary.
2. Feed a crafted (double-tagged) packet so `nft_payload_copy_vlan()` underflows
   `ethlen` and overruns the stack buffer.

Public exploitation (oss-security writeup):

- Info-leak of stack/heap addresses by copying register/stack content into `nft_set`
  elements (KASLR break).
- Code execution by overflowing into the jumpstack array to control a rule/chain
  dereference.

## Detection

- KASAN / stack-protector reports a stack OOB in `nft_payload_copy_vlan()`.
- VLAN payload rules with boundary-crossing offsets are anomalous.

## Mitigation

- Fixed by commit `696e1a48b1a1b01edad542a1ef293665864a4dd0`
  ("netfilter: nft_payload: incorrect arithmetics when fetching VLAN header bits").
  Introduced ~5.5; exploitable into 6.2-rc-era kernels.
- Disable unprivileged user namespaces to remove local reach.

## References

- [oss-security — CVE-2023-0179: Linux kernel stack buffer overflow in nftables (PoC and writeup)](https://www.openwall.com/lists/oss-security/2023/01/13/2)
- [torvalds/linux commit 696e1a4 — incorrect arithmetics when fetching VLAN header bits](https://github.com/torvalds/linux/commit/696e1a48b1a1b01edad542a1ef293665864a4dd0)
