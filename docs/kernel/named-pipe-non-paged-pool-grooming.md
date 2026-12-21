# Named pipe (PipeQueueEntry) non-paged pool grooming

> Writing unread data into a named pipe makes NPFS.SYS allocate an attacker-sized, attacker-filled `DATA_ENTRY` in the non-paged pool — the canonical primitive for spraying and hole-punching Windows kernel pool memory.

## Mechanism

!!! note
    When a process writes to a named pipe and **nothing reads** the other end,
    the Named Pipe File System (`NPFS.SYS`) must buffer that data inside the
    kernel. For writes that exceed the inline threshold (roughly a page), NPFS
    allocates a dedicated record — historically called a `DATA_ENTRY` /
    `DATA_QUEUE_ENTRY` ("PipeQueueEntry") — from the **non-paged pool** to hold
    the pending bytes.

    This gives an attacker three properties that make named pipes the go-to
    grooming primitive on Windows kernel pools:

    - **Controlled size.** The total pool allocation is `header + payload`. NPFS
      prefixes the buffer with its own `DATA_ENTRY` header (the header size
      differs slightly between Windows builds), so by choosing the write length
      you choose which pool block / segment your allocation lands in. On 64-bit
      Windows the pool header is `0x10`, and writeups commonly use a relation of
      the form `payload = target_alloc_size - header_overhead` to hit a precise
      bucket (e.g. a `0x70` block).
    - **Controlled content.** Everything after the `DATA_ENTRY` header is the raw
      bytes you passed to `WriteFile` — so the body of the freed-then-reclaimed
      object is fully attacker-controlled. (The header itself is not.)
    - **Controlled lifetime.** The allocation lives until the data is read or the
      pipe handle is closed. `ReadFile` drains and frees the entry; `CloseHandle`
      tears it down. That on-demand free is what lets you "punch holes" in a
      sprayed region to place a victim object exactly where you want it.

    Alex Ionescu publicly formalized this as kernel heap feng shui ("Sheep Year
    Kernel Heap Fengshui: Spraying in the Big Kids' Pool"): named pipes let you
    spray the non-paged pool with arbitrary-size, arbitrary-content chunks and
    then selectively free them, deterministically shaping the allocator before
    triggering an overflow or use-after-free.

## Walkthrough

The pattern is **spray → poke holes → trigger bug into a hole**.

1. Spray: create many pipes and write one unread, sized buffer into each. The
   write length selects the pool bucket.

```c
// Choose payload so total alloc lands in the target pool bucket.
// e.g. target 0x70-byte block, subtract NPFS DATA_ENTRY + pool header overhead.
#define BUFSIZE 0x28           // tune per Windows build / target bucket
BYTE payload[BUFSIZE];
memset(payload, 0x41, sizeof(payload));

HANDLE rd[N], wr[N];
for (int i = 0; i < N; i++) {
    CreatePipe(&rd[i], &wr[i], NULL, sizeof(payload));   // anonymous pipe = NPFS
    DWORD done;
    WriteFile(wr[i], payload, sizeof(payload), &done, NULL);  // allocates DATA_ENTRY
}
```

   For a *named* pipe specifically you would use `CreateNamedPipe` /
   `CreateFile(\\.\pipe\...)`; for grooming, anonymous pipes (`CreatePipe`, also
   backed by NPFS) are simpler and equivalent.

2. Poke holes: free every other allocation, leaving a checkerboard of free
   blocks of exactly the bucket size. The next victim allocation of that size
   drops into one of the freed slots.

```c
for (int i = 0; i < N; i += 2) {
    CloseHandle(wr[i]);   // frees the DATA_ENTRY for pipe i
    CloseHandle(rd[i]);
}
// Now: [USED][free][USED][free]... at the target bucket granularity.
```

3. Trigger: invoke the vulnerable driver path so the bug's object is allocated
   into a freed slot, adjacent to (or overlapping) a still-sprayed pipe buffer
   you control. For an overflow you place the victim *before* a controlled
   pipe buffer; for a UAF you reclaim the freed victim slot with a controlled
   pipe write.

??? example "Reading back / verifying the spray"
    The spray is observable in a kernel debugger by the NPFS pool tag. NPFS data
    entries are tagged (e.g. `NpFr` / pipe-related tags depending on build), so
    after spraying you can confirm placement with `!poolfind`/`!poolused` and
    inspect a chunk to see your `0x41` filler immediately after the
    `DATA_ENTRY` header:

    ```
    kd> !poolfind NpFr 0          // locate non-paged pool data-entry chunks
    kd> dd <chunk+headerlen>      // your attacker bytes (0x41414141...)
    ```

    Closing the write handle and re-checking shows the chunk return to the
    free list — the hole you will reclaim with the victim object.

## Detection

- The technique is a building block, not a vulnerability, so detection focuses
  on anomalous *volume*: a single low-privileged process creating thousands of
  pipes and writing unread, identically sized buffers is a strong grooming
  signal. ETW (`Microsoft-Windows-Kernel-File` / NPFS create + write events)
  and handle-count telemetry surface this.
- Sudden growth in non-paged pool usage attributable to NPFS pool tags around
  the time a driver crashes (pool corruption bugcheck `0x19`/`0xC2`) suggests a
  pool-overflow exploit was groomed with pipes.

## Mitigation

- Defense is mostly exploit-mitigation rather than blocking pipes (pipes are a
  core IPC primitive). Modern Windows kernel pool hardening reduces determinism:
  pool allocations are randomized, the segment heap / kLFH adds per-bucket
  randomized free lists, and `NX` non-paged pool removes the old executable
  spray target.
- Driver authors should validate sizes and use safe allocation patterns so an
  adjacent controlled pipe buffer cannot be reached by an overflow.
- Enable kernel pool corruption detection in test (`verifier` / special pool)
  to catch the overflow these grooms enable before shipping.

## References

- [Alex Ionescu - Sheep Year Kernel Heap Fengshui: Spraying in the Big Kids' Pool](https://www.alex-ionescu.com/kernel-heap-spraying-like-its-2015-swimming-in-the-big-kids-pool/)
- [Exploiting HEVD x64 Use-After-Free using Generic Non-Paged Pool Feng-Shui](https://securityinsecurity.github.io/exploiting-hevd-use-after-free/)
- [Spraying arbitrary objects into the non-paged pool - Insinuator.net](https://insinuator.net/2018/10/spraying-arbitrary-objects-into-the-non-paged-pool/)
- [Windows-Non-Paged-Pool-Overflow-Exploitation (vp777)](https://github.com/vp777/Windows-Non-Paged-Pool-Overflow-Exploitation/blob/master/readme.md)
