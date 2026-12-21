# AF_ALG crypto socket attack surface

> The `AF_ALG` (algif) socket family exposes the kernel's entire crypto subsystem to unprivileged userspace, a complex and bug-rich reachable attack surface.

## Mechanism

!!! note
    `AF_ALG` lets userspace drive the in-kernel crypto API (ciphers, hashes, AEAD, RNGs)
    through sockets — functionality originally meant for internal consumers (IPsec,
    dm-crypt, WireGuard). **Any unprivileged process can open one**, with no capability
    required, and a container can reach it regardless of its UID when seccomp is absent.
    The structural fragility — intricate reference counting, async completion callbacks,
    and error-path scatter-gather handling — combined with broad unprivileged reachability
    makes it a recurring source of LPE bugs.

## Walkthrough

Open and bind a crypto transform, then operate on it:

```c
int alg = socket(AF_ALG, SOCK_SEQPACKET, 0);    /* AF_ALG = 38 */
struct sockaddr_alg sa = {
    .salg_family = AF_ALG,
    .salg_type   = "aead",
    .salg_name   = "gcm(aes)",
};
bind(alg, (struct sockaddr *)&sa, sizeof(sa));
setsockopt(alg, SOL_ALG, ALG_SET_KEY, key, keylen);
int op = accept(alg, NULL, NULL);               /* child operation socket */
/* data in/out via sendmsg()/recvmsg() (and splice()) on `op` */
```

`accept()` on the parent yields a per-operation child socket; `algif_aead`,
`algif_hash`, `algif_skcipher` are demand-loaded modules over the `af_alg` core.

Representative confirmed bugs reachable through this surface:

- **CVE-2019-8912** — UAF in `af_alg_release_parent()`: a refcount race that drops the
  parent's refcount before checking whether a child is in an active operation.
- **CVE-2021-3543** — NULL deref in `aead_sendmsg()`: a `sendmsg()` after a prior failed
  `recvmsg()` left `ctx->tsgl` NULL.
- **CVE-2026-31431 ("Copy Fail")** — a 2017 in-place optimization sets
  `req->src = req->dst` and chains tag pages into the output scatterlist via `sg_chain()`.
  When userspace feeds the socket via `splice()`, those tag pages reference the page cache
  of the spliced file, so the AEAD write lands in cached file data — a **4-byte write to
  an arbitrary page-cache page**, bypassing file permissions. PoC: bind to
  `authencesn(hmac(sha256),cbc(aes))`, `splice()` the page cache of `/usr/bin/su` into the
  pipeline, then `recvmsg()` a 4-byte payload that lands in the target page; repeat to
  stage shellcode and escalate.

!!! warning
    The page-cache write in "Copy Fail" persists in the kernel page cache, corrupting a
    trusted on-disk binary's in-memory image for all users until eviction — a powerful but
    noisy primitive.

## Detection

Flag creation of an `AF_ALG` `SOCK_SEQPACKET` socket from untrusted contexts; it is rare
in normal application workloads.

## Mitigation

- Block `AF_ALG` socket creation with a seccomp filter on `socket(AF_ALG, ...)`.
- Disable the relevant config (e.g. `CONFIG_CRYPTO_USER_API_AEAD`) if userspace crypto
  sockets are not needed.
- Keep kernels patched: the confirmed bugs above are fixed in their respective stable
  releases (e.g. "Copy Fail" fixed in 7.0 / 6.19.12 / 6.18.22).

## References

- [Linux Kernel Crypto API Security: algif_aead Attack Surface (systemshardening)](https://www.systemshardening.com/articles/linux/linux-kernel-crypto-api-security/)
- [CVE-2026-31431 "Copy Fail" lets local users gain root in seconds (Sysdig)](https://www.sysdig.com/blog/cve-2026-31431-copy-fail-linux-kernel-flaw-lets-local-users-gain-root-in-seconds)
