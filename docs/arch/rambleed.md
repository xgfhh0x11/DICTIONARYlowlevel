# RAMBleed

> Turning Rowhammer into a *read* side channel: deducing the bits of a victim's memory (without reading it) from the data-dependent direction of Rowhammer-induced flips in the attacker's own adjacent rows.

## Mechanism

!!! note
    Rowhammer is usually framed as an integrity attack — flipping bits the attacker
    should not be able to write. RAMBleed observes it is also a **confidentiality**
    attack. Whether a given vulnerable cell flips depends on the values stored in
    its *neighboring* rows (the "data dependence" of Rowhammer): a cell is more
    likely to flip when its neighbors hold a particular bit pattern. So if an
    attacker hammers a cell it owns, and that cell sits between two victim rows, the
    *probability that the attacker's own cell flips* reveals the bit value in the
    adjacent victim row — without ever reading the victim's memory.

RAMBleed (Kwong, Genkin, Gruss, Yarom; IEEE S&P 2020) chains: (1) Rowhammer
templating to find data-dependent cells, (2) memory massaging to place the secret
in the row adjacent to the attacker's flippable cell, (3) hammering and observing
whether *the attacker's own* cell flipped to read out each secret bit. The authors
recovered a 2048-bit RSA key from an OpenSSH server with normal user privileges,
and showed it works even against ECC memory (since the attacker reads its own
flips, ECC on the victim does not hide the signal).

## Walkthrough

The attack reads one secret bit per templated, data-dependent cell:

```text
1. Template       -> find attacker-owned cells whose flip probability depends on
                     the value in the physically adjacent row (data dependence).
2. Massage        -> use "Frame Feng Shui" so the victim's secret page lands in
                     the row adjacent to such a cell (e.g. an OpenSSH RSA key page).
3. Hammer + read  -> hammer; check whether the attacker's OWN cell flipped:
                         flipped     -> adjacent victim bit = X
                         not flipped -> adjacent victim bit = !X
4. Repeat across many cells to recover the full secret (e.g. RSA private key).
```

The crucial measurement is on attacker-owned memory, so no victim read is needed:

```c
// Attacker hammers and then inspects ITS OWN page for an induced flip.
hammer(aggressor_rows_around(my_page));
int flipped = (my_page[off] != expected_value);
int secret_bit = flipped ? 1 : 0;   // direction set by the adjacent victim row
```

## Detection

- The activity is Rowhammer activity: high activation rates and ECC correctable
  errors. RAMBleed is harder to spot than integrity Rowhammer because the
  attacker only needs to read flips in its *own* memory.

## Mitigation

- Defenses that stop the underlying flips — TRR/PRAC, increased refresh,
  guard rows — also stop RAMBleed; the paper notes ECC alone is insufficient.
- Keeping secrets (private keys) from being physically co-located with
  attacker-controllable rows (domain-aware allocation) blocks the placement step.
- Constant-time / memory-encrypted handling of keys reduces the value of recovered
  bits.

## References

- [RAMBleed: Reading Bits in Memory Without Accessing Them (IEEE S&P 2020, PDF)](https://rambleed.com/docs/20190603-rambleed-web.pdf)
- [RAMBleed (author-hosted PDF, Yarom)](https://yuval.yarom.org/pdfs/KwongGGY20.pdf)
