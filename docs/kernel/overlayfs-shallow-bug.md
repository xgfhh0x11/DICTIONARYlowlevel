# overlayfs shallow bug (CVE-2023-35001)

> Despite the "overlayfs" label, this slug documents CVE-2023-35001: a netfilter `nft_byteorder_eval()` out-of-bounds read/write into the nftables jumpstack, used by Synacktiv at Pwn2Own Vancouver 2023 to root Ubuntu.

!!! warning "Naming note"
    The aliases (`nft_byteorder OOB`, "StackRot-adjacent") make clear the
    real subject is **CVE-2023-35001**, the nftables `nft_byteorder` bug
    Synacktiv exploited at Pwn2Own 2023 — not an overlayfs flaw. This note
    describes the actual CVE.

## Mechanism

!!! note "Why a u32/u16 union over-reads the register array into the jumpstack"
    nftables evaluates a rule by walking expressions that read and write a
    small per-packet register file. `nft_byteorder` is the expression that
    byte-swaps a register value (host<->network order). Its evaluator
    declares a union to alias the source and destination registers:

    ```c
    static void nft_byteorder_eval(const struct nft_expr *expr,
                                   struct nft_regs *regs,
                                   const struct nft_pktinfo *pkt)
    {
        ...
        union { u32 u32; u16 u16; } *s, *d;
        s = (void *)&regs->data[priv->sreg];
        d = (void *)&regs->data[priv->dreg];
        ...
        case 2:                 /* 2-byte elements */
            for (i = 0; i < priv->len / 2; i++)
                d[i].u16 = ntohs((__force __be16)s[i].u16);
    }
    ```

    The bug: `sizeof(union {...})` is the size of its **largest** member
    (4 bytes), so `s[i]` / `d[i]` advance by **4 bytes per index** even in
    the 2-byte (`u16`) case. With a `len` chosen so `len/2` iterations step
    past the end of the register array, the loop reads and writes **out of
    bounds of `regs->data[]`**. What lies immediately after the registers on
    the stack is the rule-evaluation context — in particular
    `struct nft_jumpstack jumpstack[NFT_JUMP_STACK_SIZE]`, which holds saved
    `rule` / `last_rule` pointers. The broken stride therefore gives a
    controlled OOB read/write over those kernel-stack pointers.

    The invariant violated is that an expression must only touch the
    fixed-size register file. By treating a 2-byte operation with a 4-byte
    stride, the evaluator turns an in-bounds register index into an
    out-of-bounds stack access.

## Walkthrough

The bug is reachable by any user who can configure nftables. On Ubuntu,
`unprivileged_userns_clone` is on by default, so an unprivileged user can
enter a user namespace and gain `CAP_NET_ADMIN` over a private net
namespace.

```bash
# Conceptually: from an unprivileged user namespace + net namespace,
# install an nft table/chain and an nft_byteorder expression in a subchain
# whose source register sits at the top of the register array and whose
# destination is at the bottom (or vice versa) with a 2-byte size and a
# length that makes the 4-byte stride walk into the jumpstack.
unshare - Urn bash      # new user + net namespace (Ubuntu default config)
```

Building the primitives from the OOB (Synacktiv's chain):

1. **Read primitive.** Position source/destination so the misaligned stride
   reads jumpstack pointers (`rule`, `last_rule`) out of bounds, leaking
   them back through register contents — yielding a kernel pointer leak.
2. **Write primitive.** Reverse it: place chosen values in registers and let
   the misaligned `d[i].u16` writes overwrite the **low 16 bits** of a
   jumpstack pointer, redirecting rule evaluation into a *fake rule* the
   attacker embedded inside expression data.
3. **Leak module/kernel base.** Use a corrupted rule handle / crafted
   `nft_byteorder` reads to leak `nf_tables.ko` and kernel base.
4. **Code execution.** Pivot through a fake `nft_payload` expression that
   copies attacker bytes (delivered in a network packet) onto a stacked
   return address, executing a ROP chain to escalate to root.

!!! warning "Requirements"
    Needs the ability to program nftables — i.e. `CAP_NET_ADMIN`, obtainable
    in an unprivileged user namespace on default Ubuntu. The published
    exploit targeted the Pwn2Own image kernel `5.19.0-35`.

## Detection

- nftables rule installs from unprivileged user namespaces are anomalous on
  most servers; auditing namespace creation + `nft` netlink ops catches the
  setup.
- KASAN reports a stack/global-out-of-bounds in `nft_byteorder_eval`.

## Mitigation

- Apply the upstream fix, which corrects the element stride so 2-byte
  byteorder operations advance 2 bytes and stay in bounds.
- Set `kernel.unprivileged_userns_clone=0` (or
  `user.max_user_namespaces=0`) to deny unprivileged users `CAP_NET_ADMIN`.

## References

- [Old bug, shallow bug: Exploiting Ubuntu at Pwn2Own Vancouver 2023 — Synacktiv](https://www.synacktiv.com/en/publications/old-bug-shallow-bug-exploiting-ubuntu-at-pwn2own-vancouver-2023)
- [CVE-2023-35001 — Red Hat Bugzilla #2220892: stack-out-of-bounds-read in nft_byteorder_eval()](https://bugzilla.redhat.com/show_bug.cgi?id=2220892)
- [synacktiv/CVE-2023-35001 — Pwn2Own Vancouver 2023 Ubuntu LPE exploit](https://github.com/synacktiv/CVE-2023-35001)
