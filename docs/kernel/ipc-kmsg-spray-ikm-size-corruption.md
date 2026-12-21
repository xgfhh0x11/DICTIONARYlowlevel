# ipc_kmsg spray / ikm_size corruption

> Mach message bodies are buffered in kernel `ipc_kmsg` allocations whose capacity is recorded in `ikm_size`; spraying messages grooms `kalloc` deterministically, and a heap overflow that inflates a victim `ikm_size` makes the kernel write subsequent messages past the real buffer — a classic iOS OOB-write-to-anything primitive (extra_recipe / mach_portal lineage).

## Mechanism

!!! note
    When a Mach message is in flight, the kernel copies it into a `struct ipc_kmsg` allocated from `kalloc`. The buffer's true capacity is stored in its own header field, `ikm_size`. The bounds check on the send path trusts that field: roughly `if (msg_and_trailer_size > kmsg->ikm_size - max_desc) /* too big */`. The invariant is that `ikm_size` always equals the real allocation size. Two facts make this exploitable:

    1. **Grooming.** `ikm_kmsg` allocations are entirely attacker-driven — send N messages of a chosen body size and you place N identically sized objects in a chosen `kalloc` zone, exhausting it into linear allocation so the next victim object lands adjacent. The `ipc_kmsg` *is* the spray.
    2. **Corruption.** If a heap overflow bug writes past an attacker-controlled allocation into an adjacent `ipc_kmsg` and **raises** its `ikm_size`, that `ipc_kmsg` now believes it is bigger than it is. The next message the kernel buffers into it (e.g. an exception message, or one delivered through a *preallocated* port) is bounds-checked against the inflated `ikm_size` and overflows the real buffer into the adjacent heap object — an out-of-bounds write whose length and contents the attacker controls.

    The structure (xnu `osfmk/ipc/ipc_kmsg.h`):

    ```c
    struct ipc_kmsg {
        mach_msg_size_t     ikm_size;     /* recorded buffer capacity */
        struct ipc_kmsg    *ikm_next;     /* freelist / queue linkage */
        struct ipc_kmsg    *ikm_prev;
        mach_msg_header_t  *ikm_header;   /* the actual message header */
        /* ... */
    };
    ```

    A port can be created with a **preallocated** `ipc_kmsg` (`mach_port_allocate_full` with the `IP_PREALLOC` behaviour): the kernel reuses that one buffer for messages sent to the port instead of allocating fresh, which is what makes a *specific*, located `ipc_kmsg` controllable and re-triggerable.

## Walkthrough

Following Ian Beer's extra_recipe (iOS 10) chain:

1. **Groom the kalloc zone with messages.** Send many Mach messages of a fixed body size to fill the target zone and force fresh, contiguous slab pages. The bodies double as the grooming spray.

```c
mach_msg_header_t *m = build_message(body_size);   /* sizes the ipc_kmsg */
for (int i = 0; i < N; i++)
    mach_msg(m, MACH_SEND_MSG, m->msgh_size, 0,
             MACH_PORT_NULL, MACH_MSG_TIMEOUT_NONE, MACH_PORT_NULL);
```

2. **Lay out the victim adjacency.** The exploit grooms the kernel map so a controllable allocation sits immediately before a target `ipc_kmsg` (and nearby an OOL-ports array and an IOSurface/`OSData` spray for later leaks). Beer's layout places an 8-page `ipc_kmsg` next to an 8-page out-of-line ports array, with ~80 MB of `OSData` sprayed via IOSurface properties around them.

3. **Overflow `ikm_size`.** Trigger the memory-corruption bug to write a few controlled bytes past the attacker buffer into the neighbouring `ipc_kmsg`, raising its `ikm_size` (the number of overflow bytes is computed at runtime). The victim `ipc_kmsg` now overlaps the first part of the following allocation.

4. **Convert to OOB write.** Send a message into the corrupted (preallocated) `ipc_kmsg`. The send-path check uses the inflated `ikm_size`, so the message body is written past the real buffer into the adjacent object (e.g. the OOL ports array), letting the attacker forge fake Mach ports / object pointers.

5. **Escalate.** Reading back the overlapped IOSurface `OSData` discloses kernel pointers (KASLR), and forging ports out of the overwritten ports array bootstraps a stronger read/write toward `tfp0` / kernel task port.

??? example "Why preallocated ports matter"
    A normal `mach_msg` send allocates a *new* `ipc_kmsg` you cannot relocate. A port created with a preallocated buffer pins one `ipc_kmsg` to a known, groomed location and lets the kernel re-fill *that exact buffer* on each send — turning a one-shot adjacency into a repeatable OOB-write trigger against the same corrupted `ikm_size`.

!!! warning
    The overflow must raise `ikm_size` to a value that still keeps the subsequent write inside *mapped* memory, or the OOB write itself panics. Grooming reliability is fragile: stray kernel allocations between your spray and the trigger break adjacency, so exploits often run a zone-GC / settling pass and re-spray. Apple later isolated `ipc_kmsg` allocations and added size hardening, so this exact primitive does not survive on modern xnu unchanged.

## Detection

- Floods of `mach_msg` sends with identical body sizes (zone grooming) and heavy use of preallocated ports are anomalous.
- Zone-poisoning / `kalloc` red-zoning and `ikm_size` sanity assertions catch the inflated-capacity write.
- Panic logs showing an OOB write originating from `ipc_kmsg_copyin*` / message-send paths.

## Mitigation

- Modern xnu segregates `ipc_kmsg` into dedicated allocations (`kalloc_type`) and validates `ikm_size`, breaking both the adjacency spray and the trust in the corrupted field.
- PAC and zone freelist randomization defeat the predictable layout the spray depends on.

## References

- [Exception-oriented exploitation on iOS — extra_recipe (Ian Beer, Project Zero)](https://projectzero.google/2017/04/exception-oriented-exploitation-on-ios.html)
- [A survey of recent iOS kernel exploits (Project Zero)](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [Grooming the iOS Kernel Heap (Azeria Labs)](https://azeria-labs.com/grooming-the-ios-kernel-heap/)
