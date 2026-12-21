# nf_tables register validation flaws (CVE-2022-1015/1016)

> Incomplete bounds validation of nftables register indexes lets a CAP_NET_ADMIN user write past the register array (CVE-2022-1015, OOB write) and leak uninitialised register/stack data (CVE-2022-1016, infoleak).

## Mechanism

!!! note "Registers as a fixed-size scratch array"
    nf_tables expressions communicate through a small fixed array of 32-bit registers, `struct nft_regs` (the `data` member is `0x50` = 80 bytes). Each expression declares which register it reads from (`sreg`) or writes to (`dreg`). The kernel must validate, at *rule-build time*, that `register_index * 4 + access_length` stays inside that 80-byte array — otherwise an expression evaluated per-packet reads or writes outside the register window.

    Two distinct correctness invariants are at stake:

    - **CVE-2022-1015 (bounds):** `nft_validate_register_store()` / `nft_validate_register_load()` check `reg * NFT_REG32_SIZE + len > sizeof_field(struct nft_regs, data)`. With `reg` taken from a fully user-controlled `u32`, the multiply `reg * 4` can wrap and/or the truncation when the index is later narrowed to a `u8 dreg`/`sreg` lets a value that *passed* validation map to an out-of-range register at runtime — an OOB write into kernel stack adjacent to the register block.
    - **CVE-2022-1016 (initialisation):** the register array is not fully zero-initialised before an expression chain runs. An expression that *reads* a register the chain never wrote returns stale stack contents, which can be copied out (e.g. into a verdict/payload), leaking kernel memory and defeating KASLR.

## Walkthrough

The store-side validation (pre-patch, simplified):

```c
/* net/netfilter/nf_tables_api.c */
int nft_validate_register_store(const struct nft_ctx *ctx,
                                enum nft_registers reg, ...,
                                unsigned int len)
{
    ...
    if (reg * NFT_REG32_SIZE + len >       /* NFT_REG32_SIZE == 4 */
        sizeof_field(struct nft_regs, data))   /* == 0x50 */
        return -ERANGE;
    ...
}
```

`nft_parse_register()` maps the user value: the legacy registers `NFT_REG_1..NFT_REG_4` are scaled, while the newer `NFT_REG32_00..` are shifted down by 4. A crafted index near `0xffffffff` can survive the arithmetic check yet, once narrowed to the `u8` register field actually used during evaluation, point outside the 80-byte array.

Trigger sketch (netlink, requires `CAP_NET_ADMIN`, e.g. in `unshare -Urn`):

1. `NFT_MSG_NEWTABLE` / `NFT_MSG_NEWCHAIN` — set up a base chain.
2. `NFT_MSG_NEWRULE` with an expression (e.g. `nft_payload`, `nft_bitwise`, `nft_immediate`) whose `NFTA_*_DREG`/`SREG` carries the boundary register index.
3. **CVE-2022-1015:** the expression's per-packet store lands outside `nft_regs`, corrupting adjacent kernel stack — a controlled write usable to pivot into ROP. See [nft tables ROP exploitation](nft-tables-rop-exploitation.md).
4. **CVE-2022-1016:** read an unwritten register and emit it; the response carries uninitialised kernel stack bytes.

??? example "Conceptual CVE-2022-1016 leak path"
    ```
    rule: payload-load -> [reg N never initialised] -> compare/return
    response NLA contains stale bytes of struct nft_regs / kernel stack
    -> kernel pointer recovered -> KASLR defeated
    ```
    Exact register index and leaked offsets depend on the kernel build; keep these conceptual unless reproduced.

!!! warning "Two CVEs, two patches"
    CVE-2022-1015 (OOB write) and CVE-2022-1016 (uninitialised-register infoleak) were disclosed together but are independent fixes. A kernel can be patched for one and still vulnerable to the other; check both commits.

## Detection

- KASAN out-of-bounds reports near `nft_*_eval` writing into `nft_regs` neighbours.
- Rules whose declared register indexes sit at the high end of the `u32` range.

## Mitigation

- CVE-2022-1015 is fixed by validating register bounds without the wrap, refusing out-of-range indexes.
- CVE-2022-1016 is fixed by zero-initialising the register array before evaluation so reads of unwritten registers cannot leak stale memory.
- Restrict unprivileged user namespaces to remove the `CAP_NET_ADMIN` foothold.

## References

- [David Bouman: CVE-2022-1015, a validation flaw in Netfilter leading to LPE](https://anatomic.rip/cve-2022-1015/)
- [oss-security: CVE-2022-1015, CVE-2022-1016 in nf_tables](https://seclists.org/oss-sec/2022/q1/205)
- [NVD: CVE-2022-1016](https://nvd.nist.gov/vuln/detail/cve-2022-1016)
