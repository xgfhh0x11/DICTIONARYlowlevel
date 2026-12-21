# TIPC heap overflow (CVE-2021-43267)

> Send a crafted TIPC `MSG_CRYPTO` message whose attacker-controlled `keylen` exceeds the buffer allocated from the payload size, overflowing a `kmalloc` chunk on the kernel heap — locally or remotely, unauthenticated.

## Mechanism

!!! note
    TIPC (Transparent Inter-Process Communication) supports a `MSG_CRYPTO` message type that
    lets cluster nodes exchange AEAD cryptographic keys. The receive path allocates a heap
    buffer sized from the message's **payload** length (validated against the packet
    boundaries) but then copies the key using a separate, attacker-controlled `keylen` field
    that is **never bounds-checked against the allocation**. The broken invariant: *the number
    of bytes copied (`keylen`) must not exceed the buffer allocated from the payload size.* A
    packet with a small body but a large `keylen` makes the `memcpy` write far past the
    `kmalloc`'d object — a classic heap buffer overflow (CVSS 9.8), reachable remotely over
    TIPC's UDP bearer (port 6118) with no authentication.

## Walkthrough

The on-wire message body:

```c
struct tipc_aead_key {
    char         alg_name[TIPC_AEAD_ALG_NAME];  /* 32 bytes */
    unsigned int keylen;                        /* attacker-controlled */
    char         key[];
};
```

Vulnerable `tipc_crypto_key_rcv` (`net/tipc/crypto.c`) sizes the allocation from the payload but
copies `keylen` bytes with no validation:

```c
u16 size = msg_data_sz(hdr);          /* payload size from header */
skey = kmalloc(size, GFP_ATOMIC);     /* allocation sized from payload */
skey->keylen = ntohl(*((__be32 *)(data + TIPC_AEAD_ALG_NAME)));
memcpy(skey->key, data + TIPC_AEAD_ALG_NAME + sizeof(__be32),
       skey->keylen);                 /* OOB write when keylen > size */
```

The fix adds a pre-copy bound check tying `keylen` to the message size and a maximum:

```c
if (unlikely(size != keylen + sizeof(struct tipc_aead_key) ||
             keylen > TIPC_AEAD_KEY_SIZE_MAX)) {
    pr_debug("%s: invalid MSG_CRYPTO key size\n", rx->name);
    goto exit;
}
```

!!! warning
    Affected: kernels **5.10 through 5.15** (MSG_CRYPTO support landed ~Sept 2020); fixed in
    5.15 and backported.

## Detection

Monitor for unexpected `MSG_CRYPTO` traffic or TIPC bearer activity, and confirm the running
kernel version against the fixed releases.

## Mitigation

- The `tipc` module is **not auto-loaded** — if TIPC is unused, ensure it is not loaded
  (`lsmod | grep tipc`) and/or blacklist it, removing the surface entirely.
- Patch to a fixed kernel ≥ 5.15 (or distro backport).

## References

- [CVE-2021-43267: TIPC Remote Linux Kernel Heap Overflow (SentinelOne Labs)](https://www.sentinelone.com/labs/tipc-remote-linux-kernel-heap-overflow-allows-arbitrary-code-execution/)
- [Exploiting CVE-2021-43267 (haxx.in)](https://haxx.in/posts/pwning-tipc/)
