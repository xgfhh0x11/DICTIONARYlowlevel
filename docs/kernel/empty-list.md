# empty_list (CVE-2018-4243)

> A partially controlled 8-byte heap out-of-bounds write of zeros in XNU's `getvolattrlist()` is groomed against the `ipc.ports` zone to zero an `ipc_port`'s reference count and type bits, yielding a dangling Mach port that is reflected up into a fake kernel task port.

## Mechanism

!!! note "Invariant: a size mismatch lets a fixed-size buffer be written past its allocation"
    `getvolattrlist()` (the `f_getattrlist`/`getvolattrlist` volume-attribute path in XNU's
    VFS layer) sizes a kernel heap buffer from a user-supplied `bufferSize`, but the amount
    of attribute data it actually writes back is determined by which attribute bits the
    caller requested, not by `bufferSize`. The packing code emits a fixed prologue
    (`ab.actual`, a `struct attribute_buffer`) plus a trailing `uint32_t` length, so when

        bufferSize < sizeof(ab.actual) + sizeof(uint32_t)

    the kernel writes past the end of the freshly allocated chunk. With `bufferSize = 0x10`
    the allocation lands in the **kalloc.16** zone and the overflow is exactly
    `0x14 + 0x4 - 0x10 = 0x8` bytes. Crucially, the overflowed tail corresponds to the
    `dirattr`/`forkattr` attribute fields, which an attacker can leave **zero** — so the
    primitive is a controlled-position write of **8 NULL bytes** off the end of a kalloc.16
    object. CWE-119: improper restriction of operations within the bounds of a memory buffer.

    The exploit's leverage comes from *what sits 8 bytes past a kalloc.16 object*. Ian Beer
    grooms the two zones so a kalloc.16 chunk at the end of its page is immediately followed
    by the first `ipc_port` on the next page (`ipc.ports` zone). The first 8 bytes of an
    `ipc_port` are `io_bits` (object type / active flags) and `io_references` (the reference
    count). Zeroing them makes the kernel believe the port has **zero references**, so the
    next operation that drops a reference frees the still-referenced port: a classic
    refcount-underflow turned use-after-free. Because the freelist of a SLUB-style zone
    stores the next-free pointer in the first bytes of a free chunk, naively overflowing a
    *free* kalloc.16 chunk would corrupt the freelist and panic; the exploit therefore
    **reverses the kalloc.16 freelist** (free all chunks in order, reallocate half) so the
    overflow always lands on the rightmost *allocated* object, adjacent to the port page,
    not on a freelist link.

## Walkthrough

The PoC `empty_list` was published for the iOS 11.3.1 kernel (Project Zero issue 1564).
The stages below mirror its structure; they are conceptual and for authorized research only.

!!! warning "Heap grooming is the whole exploit"
    The bug is an 8-byte zero write; everything load-bearing is the deterministic placement
    of a kalloc.16 victim directly before an `ipc_port`. Get the grooming wrong and you
    either no-op (overflow into your own padding) or panic (overflow a freelist link).

1. Shape the zones into alternating blocks of `kalloc.16` and `ipc.ports`. OOL (out-of-line)
   Mach port descriptors are a convenient allocation primitive for both: an array of port
   names sent in a `mach_msg` allocates a kalloc'd backing buffer, and the receiving side
   materializes real `ipc_port` objects.

2. Reverse the kalloc.16 freelist so a *just-allocated* victim chunk sits at the end of a
   page, with the first `ipc_port` of the following page one slot away:

   ```c
   // Trigger the OOB write: 0x10-byte buffer, request layout so the
   // 8-byte trailer (dirattr/forkattr == 0) spills past the chunk.
   struct attrlist al = {0};
   al.bitmapcount = ATTR_BIT_MAP_COUNT;
   al.commonattr  = /* attrs sized so packed output > bufferSize */;
   char buf[0x10];
   getattrlistat(AT_FDCWD, "/", &al, buf, sizeof(buf), 0); // writes 8 zero bytes OOB
   ```

   Expected effect: the adjacent `ipc_port`'s first 8 bytes (`io_bits`, `io_references`)
   become 0.

3. Reference-count the now-zeroed port to drop it. Calling
   `mach_port_set_attributes(..., MACH_PORT_DNREQUESTS_SIZE, ...)` (or another path that
   deallocates kernel port state) frees the `ipc_port` while user space keeps a populated
   `ipc_entry` — i.e. a **send/receive right to a freed port**. Expected state: a dangling
   port name in the task's port namespace.

4. Force a zone garbage-collection so the freed `ipc_port` page is returned and reusable by
   a different zone, then **reallocate over the dangling port** with an OOL ports array whose
   bytes are attacker-controlled. Place a pointer to a *second* real port so it overlaps the
   dangling port's `ip_context` field.

5. Leak a kernel pointer: `mach_port_get_context()` on the dangling name returns the value
   sitting at `ip_context`, disclosing the address of the overlapping port. This defeats
   kernel-pointer secrecy / KASLR for the heap object.

   ```c
   mach_port_context_t ctx = 0;
   mach_port_get_context(mach_task_self(), dangling_name, &ctx);
   // ctx == kernel address of the overlapping ipc_port
   ```

6. Reallocate the freed page again, this time with **pipe buffers** whose contents form a
   fake `ipc_port`. Because step 5 told you the kernel address of the controlled bytes, you
   can construct a self-consistent fake port (correct `io_bits`, a fake `ip_kobject`, etc.).

7. Promote the fake port into a **fake kernel task port** (`IKOT_TASK`) whose `ip_kobject`
   points at a controlled fake `task`. `mach_vm_read`/`mach_vm_write` against that port then
   give arbitrary kernel read/write, the standard end state of modern XNU port-corruption
   chains.

??? example "Why zeros are enough"
    Most heap overflows need *attacker-chosen* values. Here the win is structural: the
    `ipc_port` reference count is small and unsigned, so writing zero into
    `io_references`/`io_bits` is sufficient to make the very next deallocation free a live
    object. No precise value control over the overflow is required — only precise *position*.

## Detection

- A volume/attribute query (`getattrlist`/`getattrlistat` with volume attrs) immediately
  followed by `mach_port_set_attributes` and rapid Mach port allocation/free churn is an
  anomalous sequence worth flagging in EDR/syscall telemetry.
- Kernel panics with corrupted `ipc_port` `io_bits`/`io_references`, or zone-element
  integrity asserts in `ipc.ports`, are consistent with this class of corruption.

## Mitigation

- Patched in iOS 11.4, macOS 10.13.5, tvOS 11.4, watchOS 4.3.1 by correcting the
  `getvolattrlist()` bounds check so output cannot exceed the caller's `bufferSize`.
- Later XNU hardening (zone-require checks, `zone_id` validation, port-poisoning, and
  PAC-signed kernel pointers) directly attacks steps 4-7: fake-port construction and
  kernel-task-port forgery.

## References

- [NVD - CVE-2018-4243](https://nvd.nist.gov/vuln/detail/CVE-2018-4243)
- [Project Zero - A survey of recent iOS kernel exploits](https://projectzero.google/2020/06/a-survey-of-recent-ios-kernel-exploits.html)
- [Ian Beer (announcement of empty_list PoC, Project Zero issue 1564)](https://x.com/i41nbeer/status/1006922816552361984)
- [MustachiOS - Covering Ian Beer's exploit techniques for the getvolattrlist bug](http://4ldebaran.blogspot.com/2018/07/covering-ian-beers-exploit-techniques.html)
