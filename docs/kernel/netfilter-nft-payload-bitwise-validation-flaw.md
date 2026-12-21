# netfilter nft_payload bitwise validation flaw (CVE-2022-1015)

> An integer overflow in nf_tables register-index validation lets a crafted register pass bounds checking, giving out-of-bounds read and write relative to `struct nft_regs` on the kernel stack.

## Mechanism

!!! note
    nf_tables expressions read and write a small register file (`struct nft_regs`) that
    lives on the kernel stack while a rule evaluates. The invariant is that every
    register index an expression names must fit inside that register file. The validator
    computes the bound in 32-bit arithmetic, and that arithmetic overflows.

The validation in `nft_validate_register_store()` / `nft_validate_register_load()` is:

```c
if (reg * NFT_REG32_SIZE + len > sizeof_field(struct nft_regs, data))
        return -EINVAL;
```

With `NFT_REG32_SIZE == 4`, a large attacker-controlled `reg` (near `0xffffffff`)
overflows on the `* 4`, so the product wraps small and the check passes. Only the low
byte is later truncated into the 8-bit `dreg`/`sreg`, but the validator has already
accepted an index outside the legal range — giving OOB access relative to the register
file.

## Walkthrough

The fix (`6e1acfa387b9`, "netfilter: nf_tables: validate registers coming from
userspace.") validates the register *value* properly rather than the overflowing
product. The bug became reachable when `nft_parse_register_store()` was added in v5.12
(`345023b0db3`).

Public exploitation primitives (David Bouman):

- **OOB read** via an `nft_payload` expression, which copies up to `0xff` bytes into
  registers — read past `nft_regs` to leak kernel `.text` (KASLR bypass) off the stack.
- **OOB write** via `nft_payload_set`, which writes register contents back out
  (range ~`0x304`–`0x450` relative to `nft_regs`).
- **`nft_bitwise` with a zero shift** copies OOB-read data into a valid register so it
  can be exfiltrated — this is the "bitwise" pivot the alias names.

The chain leaks kernel base, then overwrites a stack return address with a ROP chain
calling `prepare_kernel_cred()` / `commit_creds()` / `switch_task_namespaces()`.

!!! warning
    Reachable from an unprivileged user via user namespaces (which grant
    `CAP_NET_ADMIN` in the new netns).

## Detection

- KASAN flags the OOB store/load against `nft_regs` on a debug kernel.
- Rules using `nft_payload`/`nft_payload_set` with absurd register indices are a
  signature.

## Mitigation

- Fixed by `6e1acfa387b9`; kernels from 5.12 to the fix are affected.
- Disable unprivileged user namespaces to remove local reach.

## References

- [CVE-2022-1015: A validation flaw in Netfilter leading to LPE (anatomic.rip)](https://anatomic.rip/cve-2022-1015/)
- [oss-security — CVE-2022-1015, CVE-2022-1016 in nf_tables](https://www.openwall.com/lists/oss-security/2022/03/28/5)
