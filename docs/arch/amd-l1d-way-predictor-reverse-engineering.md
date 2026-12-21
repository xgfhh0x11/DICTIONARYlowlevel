# AMD L1D Way Predictor Reverse Engineering

> Recover the undocumented µTag hash AMD uses to predict which L1D *way* holds an address, turning the power-saving predictor into a side channel (Collide+Probe / Load+Reload).

## Mechanism

!!! note "Why it works"
    To save power, AMD's L1D cache (Bulldozer through Zen 2) does **not** probe all
    ways in parallel. A small **way predictor** hashes the *virtual* address into an
    8-bit **µTag** and uses it to look up a single predicted way, so only that way is
    energized on a load.

    The invariant the attacker abuses: **two different virtual addresses with the
    same µTag are treated as a collision.** When the second address is accessed, the
    predictor mispredicts, the load is replayed against the correct way, and the
    access is **measurably slower**. Because there are only **256 µTags**, an
    attacker can cheaply find a virtual address that collides with a victim's, then
    use the timing of that collision to monitor the victim — with **no shared memory
    and no knowledge of physical addresses**.

    The µTag is a *linear* (XOR-based) function of virtual-address bits. Bits 0–5 are
    the line offset and bits 6–11 select the L1D set; only **bits 12–27** feed the
    µTag hash. Linearity means each of the 8 output bits is just an XOR of a fixed
    subset of those bits, so the whole function can be solved for.

Compare with [Flush+Reload](../sidechannel/flush-reload.md): Load+Reload gives a
similar same-core trace but, unlike Flush+Reload, it does **not** invalidate the
line (no `clflush`), so it triggers no LLC evictions and is stealthier.

## Walkthrough

**1. Build a µTag-collision timing primitive.** Access address `a`, then access a
candidate `b`; if `b` shares `a`'s µTag the predictor mispredicts and the second
access is slow.

```c
// rdtscp-timed access; a and b are distinct virtual addresses.
static inline uint64_t probe(void *a, void *b) {
    maccess(a);                 // train predictor with a's way for its µTag
    uint64_t t = time_load(b);  // if µTag(b)==µTag(a): misprediction -> slow
    return t;
}
```

**2. Reverse-engineer the hash.** Hold all candidate addresses in one L1D set
(bits 6–11 fixed), flip one bit in range 12–27 at a time, and record which flips
flip the collision outcome. Each µTag output bit becomes a linear equation:

```text
a_27 x_27 ⊕ a_26 x_26 ⊕ ... ⊕ a_12 x_12 = y_s
```

Solving the system recovers the XOR sets. On Zen / Zen+ the recovered function is:

??? example "Recovered µTag hash (Zen / Zen+, from the paper)"
    ```text
    h(v):  each output bit b0..b7 is an XOR of two virtual-address bits
           that are 8 apart, e.g.
      b0 = v12 ⊕ v27
      b1 = v13 ⊕ v22
      b2 = v14 ⊕ v21
      b3 = v15 ⊕ v20
      b4 = v16 ⊕ v19
      b5 = v17 ⊕ v18
      b6 = v18 ⊕ v23
      b7 = v19 ⊕ v24
    (Zen 2 splits each 4 kB page into two halves, doubling the µTags.)
    ```

**3. Collide+Probe** — monitor a victim sharing the logical core without shared
memory: pick an attacker address whose µTag equals the target's, prime it, let the
victim run, then re-time it. A slow access means the victim accessed a colliding
address.

```text
$ ./collide_probe --victim-utag 0x5a
chosen attacker VA 0x7f3c12000 : µTag 0x5a   (collision)
idle round:   reload =  47 cycles  (no victim access)
victim round: reload = 112 cycles  (victim touched colliding line)
```

**4. Load+Reload** — same physical core, shared (read-only) memory: *load* the
shared line, let the victim run, *reload* it. The way predictor reveals the
victim's access through the misprediction penalty, **without** evicting the line.

!!! warning "Noise and microarch coverage"
    Only **one** way is predicted, so SMT siblings, prefetchers, and the
    replacement policy add noise — pin threads and disable prefetchers. The exact
    µTag function differs across Zen generations; re-run the bit-flip recovery on the
    target CPU rather than assuming the published formula.

## Mitigation

- AMD's guidance: way-prediction behavior is controlled by chicken bits / microcode;
  later cores can disable or randomize the predictor.
- Generic Spectre-class hygiene (KPTI-style isolation, no secret-dependent VAs in
  shared pages) limits what the channel can observe.

## References

- M. Lipp, V. Hadžić, M. Schwarz, A. Perais, C. Maurice, D. Gruss. *Take A Way:
  Exploring the Security Implications of AMD's Cache Way Predictors.* AsiaCCS 2020 —
  <https://gruss.cc/files/takeaway.pdf>
- PC Perspective, *Making a Hash Of AMD's L1D cache way predictor* —
  <https://pcper.com/2020/03/amds-l1d-vulnerability/>
