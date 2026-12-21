# TIPC MSG_CRYPTO heap overflow (CVE-2021-43267)
> A trusted `keylen` field in the Linux TIPC `MSG_CRYPTO` path lets `tipc_crypto_key_rcv()` `memcpy` attacker-controlled key bytes past a too-small kernel heap allocation — local or remote (CVSS 9.8).

## Mechanism

!!! note
    **Bug class:** [heap-buffer-overflow](../primitive/heap-buffer-overflow.md) from an **unvalidated length field**. The TIPC (Transparent Inter-Process Communication) module sizes a kernel heap allocation from one message field but copies based on a *different*, attacker-controlled field (`keylen`) that is never bounds-checked.

In September 2020 TIPC added a peer message type `MSG_CRYPTO` so nodes can exchange symmetric crypto keys (AES-GCM). The wire payload is a `struct tipc_aead_key`:

- `alg_name[]` — algorithm name
- `keylen` — key length in bytes
- `key[]` — variable-length key data

`tipc_crypto_key_rcv()` validates that the *message header size* and *total message size* are consistent with the actual packet length — but it never checks that `keylen` fits within the buffer it allocates. The invariant "the copy length is bounded by the allocation size" is broken: an attacker sends a small body (so a small heap object is allocated) while declaring a large `keylen`, and the subsequent `memcpy(skey->key, …, skey->keylen)` writes far beyond the object.

!!! warning
    Because TIPC can be carried over a UDP bearer (and Ethernet), the overflow is reachable **remotely within the network** as well as locally — no elevated privileges needed to participate in TIPC. Local exploitation is easier (more heap control); remote is feasible thanks to TIPC's own structures.

## Walkthrough

(High-level, from the SentinelOne Labs disclosure.)

1. **Reach the parser.** TIPC must be active (kernel module loaded, a bearer enabled). Craft a `MSG_CRYPTO` packet.
2. **Undersize the allocation.** Set the body small so `tipc_crypto_key_rcv()` allocates a small heap object for the key.
3. **Oversize the copy.** Set `keylen` to an arbitrary large value. The size checks only compare message/header sizes to the packet length — `keylen` slips through.
4. **Overflow.** The copy of the "key" overruns the allocation, corrupting adjacent heap objects — a controllable linear overflow whose content (the key bytes) is attacker-supplied, suitable for grooming into a write primitive (see [slab-grooming](slab-grooming.md), [heap-grooming-feng-shui](../primitive/heap-grooming-feng-shui.md)).

??? example "Why the check was insufficient"
    The validation function only ensured the message size in the header was within the bounds of the actual packet — e.g. a 20-byte packet declaring a 10-byte message passes — without ever reconciling `keylen` against the allocated size before copying.

## Detection

- **TIPC exposure audit.** Most systems never use TIPC; if the `tipc` module is loaded or a bearer is enabled without an operational reason, that is itself the finding. Alert on `tipc` module load and `tipc bearer enable`.
- **Network signatures.** TIPC over UDP commonly uses port 6118; flag unexpected TIPC traffic, and `MSG_CRYPTO` messages whose declared `keylen` is inconsistent with the packet length.
- **Kernel oops / heap corruption.** Slab redzone or freelist-corruption panics correlated with TIPC activity (KASAN out-of-bounds write reports in `tipc_crypto_key_rcv` on instrumented kernels) are direct evidence.

## Mitigation

- **Apply the upstream patch** (merged 2021-10-29). The fix validates sizes — including `keylen` against the allowed maximum and against the message size — *before* copying. Affected: Linux 5.10 through 5.15.
- **Disable / blacklist TIPC** where unused: prevent autoload of the `tipc` module (`install tipc /bin/true`) so the attack surface is absent.
- **Restrict the bearer.** If TIPC is required, confine it to trusted L2 segments and firewall the UDP bearer port.
- **Hardening defenses in depth.** [slab-freelist-hardening](../mitigation/slab-freelist-hardening.md), KASAN in test fleets, and structure-layout randomization raise the cost of converting the overflow into control.

## References

- [SentinelOne Labs — CVE-2021-43267: TIPC Remote Linux Kernel Heap Overflow](https://www.sentinelone.com/labs/tipc-remote-linux-kernel-heap-overflow-allows-arbitrary-code-execution/)
- [The Hacker News — Critical RCE Vulnerability Reported in Linux Kernel's TIPC Module](https://thehackernews.com/2021/11/critical-rce-vulnerability-reported-in.html)
- [Threatpost — Critical Linux Kernel Bug Allows Remote Takeover](https://threatpost.com/critical-linux-kernel-bug/176000/)
