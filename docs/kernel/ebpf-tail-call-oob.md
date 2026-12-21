# eBPF tail_call OOB (CVE-2022-2905)

> The eBPF verifier's range analysis over-approximated the `bpf_tail_call` index, so a program could call `bpf_tail_call` with a key larger than the prog-array's `max_entries`; the x86 JIT then indexed `bpf_array->ptr` out of bounds, a slab out-of-bounds read into kernel heap.

## Mechanism

!!! note "Why an over-approximated index escapes the safety check"
    `bpf_tail_call(ctx, &prog_array, index)` jumps from one eBPF program
    into another stored at slot `index` of a `BPF_MAP_TYPE_PROG_ARRAY` map.
    The backing storage `bpf_array->ptr` is allocated for exactly
    `max_entries` slots at map-creation time, so any access must satisfy
    `index < max_entries`.

    There are two ways `bpf_tail_call` is compiled:

    - If `index` is **not** a known constant, the kernel falls back to the
      interpreter, which performs an explicit runtime bound check
      (`if (index >= array->map.max_entries) return;`).
    - If the verifier proves `index` is a constant within range, the x86 JIT
      emits a fast inlined path that indexes `bpf_array->ptr[index]`
      **without** a runtime bound check, trusting the verifier's proof.

    The bug is in that proof. The verifier's value-range analysis uses
    `tnum` and min/max bounds that *over-approximate* the true set of values.
    Because of a flaw in `tnum`, a `key` that is actually larger than
    `max_entries` could be deemed "within range" — i.e. the verifier
    believed it was a safe constant index. So instead of forcing interpreter
    mode (the safe fallback) or rejecting the program, the verifier accepted
    it and let the JIT emit the unchecked fast path. As the BRF authors put
    it: "calling `bpf_tail_call` with a key larger than the `max_entries`
    does not violate the semantic rules enforced by the verifier ... since
    the value range analysis mechanism in the verifier over-approximates the
    range, a key larger than the `max_entries` could be deemed within the
    range."

    At runtime the JITted code computes `bpf_array->ptr[key]` with `key >
    max_entries`, reading a `bpf_prog *` from past the end of the slab
    allocation — a controlled slab out-of-bounds read and an information-leak
    / potential type-confusion primitive. The Red Hat advisory summarises it
    as: "A `bpf_tail_call` with a key larger than the `max_entries` of the
    map can cause an out-of-bound access when the x86 JIT compiler tries to
    index `bpf_array->ptr` using the invalid key."

    CVE-2022-2905 was discovered by **BRF (the eBPF Runtime Fuzzer)**, which
    found that the root cause is a `tnum` range-analysis flaw. It is fixed in
    v6.0-rc4 (backported, e.g. stable 5.19.6).

## Walkthrough

BRF's published proof-of-concept is minimal: create a prog-array with a
small `max_entries`, then tail-call with an index beyond it.

```c
// Figure 7, BRF paper (simplified PoC of CVE-2022-2905)
DEFINE_BPF_MAP(map_0,
    BPF_MAP_TYPE_PROG_ARRAY,   // map type
    uint32_t,                  // key type
    uint32_t,                  // value type
    36                         // max_entries
);

SEC("cgroup/sock_create")
int func(struct bpf_sock *ctx) {
    bpf_tail_call(ctx, &map_0, 49);   // 49 > 36 == max_entries
    return 0;
}
```

**1. Create the prog-array** with `max_entries = 36`; the kernel allocates
`bpf_array->ptr` for 36 `bpf_prog *` slots.

**2. Tail-call out of bounds.** The literal key `49` exceeds 36. On the
vulnerable kernel the verifier's over-approximated range deems `49` "in
range," so the program is accepted and JIT-compiled instead of being
rejected or demoted to the interpreter.

**3. OOB read at runtime.** When the program runs, the JITted fast path
indexes `bpf_array->ptr[49]`, reading a pointer 13 slots past the end of the
allocation:

```
slab object: [ ptr[0] ptr[1] ... ptr[35] ] | <adjacent slab memory>
read index 49 ------------------------------------------^ OOB
```

**4. Observe / confirm.** On a KASAN kernel the access is reported as a slab
out-of-bounds read (matching the CVE summary "slab-out-of-bound read in
bpf"):

```
==================================================================
BUG: KASAN: slab-out-of-bounds in ... (bpf_tail_call / array_map ...)
Read of size 8 at addr ffff8881........ by task poc/PID
==================================================================
```

The leaked pointer points into adjacent kernel objects; combined with heap
grooming this becomes an info-leak (defeating KASLR) or, if the OOB slot is
made to hold an attacker-influenced `bpf_prog`-shaped object, a control-flow
primitive.

## Detection

- Verifier-acceptance bug: a malicious program loads without error on
  vulnerable kernels, so detect at load time. Audit `BPF_PROG_LOAD` from
  unprivileged contexts and flag prog-array tail calls with constant keys
  near/above `max_entries`.
- KASAN builds report the slab OOB directly at trigger time.
- Patched kernels reject the program or force interpreter mode; a sudden
  shift of a previously-accepted program to rejection indicates the fix.

## Mitigation

- Patch to v6.0-rc4 or a backport containing the fix (e.g. stable 5.19.6).
- Set `kernel.unprivileged_bpf_disabled=1` to require root / `CAP_BPF` for
  loading eBPF programs, removing the unprivileged attack surface.
- In containers, block the `bpf` syscall via seccomp and drop
  `CAP_BPF`/`CAP_SYS_ADMIN`.

## References

- [Red Hat Bugzilla — CVE-2022-2905 (slab-out-of-bound read in bpf)](https://bugzilla.redhat.com/show_bug.cgi?id=CVE-2022-2905)
- [BRF: eBPF Runtime Fuzzer (arXiv 2305.08782) — Sec. 8.2, Figure 7](https://arxiv.org/abs/2305.08782)
- [Debian security tracker — CVE-2022-2905](https://security-tracker.debian.org/tracker/CVE-2022-2905)
