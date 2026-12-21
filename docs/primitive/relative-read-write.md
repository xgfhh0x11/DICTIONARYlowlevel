# Relative read/write

> An attacker-influenced offset is applied to a known base pointer, letting them read or write memory at `base + offset` outside the intended object — a bounded but positionable access; CWE-823.

## Mechanism

!!! note "The invariant"
    Code reaches a field by adding an offset to a base pointer: `p = base + i*stride`. The invariant the code must preserve is that the computed pointer stays **inside the intended object** — `0 <= i < count`. CWE-823 ("Use of Out-of-range Pointer Offset") describes the violation exactly: the product "performs pointer arithmetic on a valid pointer, but it uses an offset that can point outside of the intended range of valid memory locations for the resulting pointer."

    When the offset/index comes from an untrusted source (or from a miscalculation) and is not bounds-checked, the resulting access is **relative**: the attacker does not yet have an *arbitrary* pointer, but they can position the access at a *displacement* from a base they don't control directly. This is weaker than an arbitrary read/write — the base is fixed by the allocator/layout — yet far more powerful than a fixed overflow, because the offset (and often its sign) is attacker-chosen:

    - **Relative read** → leak whatever lives at `base + offset`: a heap pointer, a saved return address, a canary, a libc address — defeating ASLR/KASLR by disclosing the very bases needed to escalate.
    - **Relative write** → corrupt a chosen neighbor: an adjacent object's size/length field, a function pointer, allocator metadata, or a length used to *widen the next access* into a true arbitrary primitive.

    The classic bootstrap is: a relative read leaks a base address, then a relative (or upgraded) write uses it. A relative write that lands on a *length* or *pointer* field is the usual stepping stone from "positionable" to "arbitrary."

## Walkthrough

A user-controlled index into an array of pointers, with no bounds check, is the canonical relative read/write — the shape CWE-823 calls out (untrusted offset used to index a structure):

```c
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>

uint64_t *table;          /* base pointer */
size_t    count = 4;

uint64_t rel_read(long i)            { return table[i]; }          /* table + i*8 */
void     rel_write(long i, uint64_t v){ table[i] = v; }            /* no 0<=i<count check */

int main(void) {
    table = calloc(count, sizeof(uint64_t));
    long i; uint64_t v;
    while (scanf("%ld", &i) == 1) {
        if (i < 0) { scanf("%lu", &v); rel_write(-i - 1, v); }     /* negative i: write below base */
        else        printf("%p\n", (void*)rel_read(i));            /* positive i: read above base */
    }
    return 0;
}
```

Negative and large-positive indices walk off both ends of `table`, since the index is signed/unbounded:

```bash
$ gcc -g rel.c -o rel
$ printf '64\n' | ./rel            # read table+64*8 = 512 bytes past the 32-byte object
0x7f3a9c0d2b40                     # leaks an adjacent heap/libc pointer -> ASLR defeated
```

??? example "From relative to arbitrary, conceptually"
    A relative read first leaks a base (heap or libc). The attacker then computes the displacement from `table` to a target (e.g. a saved GOT entry or an adjacent object's length field) and issues a relative write there. If that write lands on a *length/size* field controlling a later copy, the next operation becomes an out-of-bounds write of attacker-chosen extent — i.e. the relative primitive is upgraded to an arbitrary write. Real CVEs in this class include media/file parsers that treat an untrusted file value as a pointer offset (CVE-2010-1281, CVE-2009-3129, both cited by CWE-823).

!!! warning "Sign and stride footguns"
    - A *signed* index gives access **below** the base as well as above it; an *unsigned* one only walks forward. Negative indices are the easy route to allocator metadata sitting just before a heap chunk.
    - The displacement is in *elements*, scaled by `stride` (`sizeof(*table)`). Forgetting the multiply (`i*8` here) miscalculates the target; the access granularity is the element size, not bytes.
    - Page boundaries bite: a relative access far past the object may hit an unmapped page and crash (a DoS) rather than leak — useful as an oracle, fatal if you needed the data.

## Detection

- AddressSanitizer flags reads/writes outside the allocation's redzone, pinpointing the out-of-range offset.
- Static analysis (CodeQL, Coverity, Polyspace CWE-823 checkers) flags pointer arithmetic where the offset is tainted or not provably within `[0, count)`.
- Fuzzing index/offset fields drives them out of range and surfaces the crash/leak.

## Mitigation

- Bounds-check every index/offset against the object's element count *before* the arithmetic; reject negative indices for unsigned-intent accesses.
- Use safe abstractions that carry length (Rust slices, `std::span`/`std::vector::at`, fat pointers) so the bounds travel with the buffer.
- Keep sensitive data (pointers, lengths, canaries) out of the same flat array as attacker-indexed data; separate trust domains.

## References

- [CWE-823: Use of Out-of-range Pointer Offset (MITRE)](https://cwe.mitre.org/data/definitions/823.html)

See also: [arbitrary-read-primitive](arbitrary-read-primitive.md), [arbitrary-write-primitive](arbitrary-write-primitive.md), [out-of-bounds-write](out-of-bounds-write.md), [improper-validation-of-array-index](improper-validation-of-array-index.md), [information-leak-memory-disclosure](information-leak-memory-disclosure.md).
