# Elastic objects

> Kernel objects whose allocation size and in-band length field are attacker-controlled, so they can be sprayed into any kmalloc cache and have their length corrupted into an out-of-bounds read.

## Mechanism

!!! note
    An **elastic object** (Chen, Lin, Xing — ACM CCS 2020, "A Systematic Study of Elastic
    Objects in Kernel Exploitation") contains a **length field that controls the size of an
    elastic kernel buffer**; when the kernel later reads that buffer it trusts the length to
    decide how many bytes to read or write. Two structural forms: the buffer is enclosed in
    the object (a trailing flexible array), or the object holds a pointer to an external
    buffer.

    Two properties make them powerful. (1) Because the allocation size is driven by a
    user-controlled length, the *same* object type can be steered into different
    `kmalloc-N` caches to match and reclaim a freed victim of arbitrary size — universal
    heap spray. (2) Corrupting the in-band length field with an OOB write turns a later read
    into an over-read of neighboring kernel memory: leaking a function pointer breaks KASLR,
    over-reading a freed slot leaks the heap cookie, and if the object holds a *pointer* the
    over-read approaches an arbitrary read.

    The paper's discovery tool is **ELOISE** (ExploitabLe Object dIScovEry). Across 40
    vulnerabilities, elastic objects enabled KASLR/cookie disclosure in 27/40 and arbitrary
    read in 8/40.

## Walkthrough

The canonical elastic object is the System V message header `struct msg_msg`:

```c
struct msg_msg {
    struct list_head m_list;
    long             m_type;
    size_t           m_ts;        /* message text size = elastic LENGTH field */
    struct msg_msgseg *next;      /* pointer to next data segment */
    void            *security;
    /* message data follows inline */
};
```

`msgsnd()` -> `load_msg()` -> `alloc_msg()` sizes the first chunk as
`min(len, DATALEN_MSG)` with `DATALEN_MSG = PAGE_SIZE - sizeof(struct msg_msg) = 0xfd0`, so
choosing the message length sprays `msg_msg` into a chosen `kmalloc-N` to reclaim a freed
victim. Length-corruption read:

1. Place a `msg_msg` adjacent to/overlapping a victim and queue it (don't receive yet).
2. Corrupt `m_ts` to a larger value via a separate OOB write / UAF.
3. Call `msgrcv()` — the kernel copies `m_ts` bytes back to userland, reading **past** the
   real buffer into adjacent kernel memory (OOB read / info leak).
4. If the corruption also sets `next`, the segment-traversal loop follows the
   attacker-controlled pointer for a near-arbitrary read.

!!! warning
    The paper's own worked example is `xfrm_replay_state_esn` (length field `bmp_len`, read
    back via `recvmsg`), which over-reads into an adjacent object's `f_op`
    (`ext4_file_operations`) to defeat KASLR. `msg_msg` is listed in its elastic-object table;
    the `m_ts`/`msgrcv` mechanics above are sourced from kernel-accurate writeups.

## Mitigation

ELOISE proposes isolating elastic objects into dedicated shadow caches (e.g.
`kmalloc-isolated-N`) via a `__GFP_ISOLATE` flag so a bug in an ordinary cache cannot place
an elastic object adjacent to its victim (~0.19% overhead). General slab freelist
hardening/randomization also reduces deterministic adjacency.

## References

- [A Systematic Study of Elastic Objects in Kernel Exploitation (CCS '20)](https://zplin.me/papers/ELOISE.pdf)
- [ACM DL: 10.1145/3372297.3423353](https://dl.acm.org/doi/10.1145/3372297.3423353)
- [Wall of Perdition: msg_msg / m_ts / msgrcv mechanics (syst3mfailure)](https://syst3mfailure.io/wall-of-perdition/)
