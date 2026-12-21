# Pathfinder

> High-resolution control-flow attacks that read and poison the conditional branch predictor's Path History Register and Pattern History Tables to reconstruct a victim's exact branch history and leak secrets.

## Mechanism

Modern Intel cores predict conditional branches with a TAGE-like predictor built from two key structures: a **Path History Register (PHR)**, which folds together the addresses *and* taken/not-taken order of recent branches, and a set of **Pattern History Tables (PHTs)** of saturating counters indexed by a hash of `(branch PC, PHR)`. Pathfinder (Yavarzadeh et al., ASPLOS 2024) treats both as readable and writable state.

!!! note "Why it works"
    The PHR is *not* a simple bitmap of taken/not-taken outcomes — it is "a complex combination of multiple addresses and target bits for each taken branch." Because each taken branch perturbs the PHR in an address- and order-dependent way, the PHR value at a point in execution is a near-unique fingerprint of the control-flow path that reached it. An attacker who can recover the PHR can therefore reconstruct the exact sequence of taken branches (up to ~194 recent taken branches directly, and effectively unlimited history via an iterative "extended read"). And because the PHTs are shared and addressable by `(PC, PHR)`, an attacker can also *write* counter states to force a victim into a chosen misprediction — a Spectre-style mistraining primitive with branch-level precision.

## Walkthrough

The attack provides four primitives over the conditional branch predictor:

1. **Read PHR** — recover the current PHR to reconstruct the last taken branches.
2. **Extended Read PHR** — iterate to recover branch history beyond the ~194-branch window.
3. **Read PHT** — read the saturating-counter state at a specific `(PC, PHR)` entry.
4. **Write PHT** — force a counter to a chosen state, biasing a future prediction.

To read or write a specific PHT entry, the attacker executes a conditional branch with a chosen program counter immediately preceded by a chosen PHR value. The reference implementation builds these PHR states with assembly macros (clear, shift, and "PHR_Model" setters):

```text
# Pathfinder primitives are assembly macros over the branch predictor
# (from attack.nasm in the reference PoC)
PHR_Clear        ; reset the path history register to a known state
PHR_Shift        ; advance PHR by one taken branch
PHR_Model ...    ; set PHR to a specific target value before the probed branch
```

Reconstruction is an offline binary-analysis step: the observed PHR is decoded 2 bits ("doublets") at a time, and **angr** enumerates the control-flow paths in the victim binary that are consistent with the recovered PHR.

```bash
git clone --recursive https://github.com/hoseinyavarzadeh/pathfinder_source.git
chmod a+x *.sh
./install.sh      # build PoC + angr-based PHR analyzer
./run.sh          # run read/write primitive demo against a victim function
```

The paper demonstrates two end-to-end case studies:

- **AES key recovery** — poisoning/observing branches to recover intermediate values and reconstruct the secret AES key.
- **Secret-image recovery** — capturing the *complete* control flow of `libjpeg` routines while it decodes an image, recovering the image itself.

!!! warning
    The public PoC targets Intel 12th/13th/14th-generation P-cores; the authors note the technique generalizes to earlier microarchitectures but the branch-predictor-specific offsets must be re-derived per core. This is a microarchitectural attack, not a software bug — it reads architectural-secret-dependent *control flow*, so any data-dependent branching (key schedules, table lookups, image decode paths) is potentially exposed.

## Mitigation

Pathfinder is closely related to the Spectre v1 (PHT) class. Vendors responded in April 2024: Intel issued security announcement **INTEL-2024-04-26-001** and pointed to existing Spectre-v1 guidance; AMD published **AMD-SB-7015**; CERT/CC tracked it as **VU#157097**. Defenses are the standard branch-predictor-isolation and constant-time toolbox: avoid secret-dependent branches, use data-oblivious / constant-time crypto, and apply branch-predictor flushing or partitioning (e.g., IBPB) across security domains.

## References

- [Pathfinder: High-Resolution Control-Flow Attacks Exploiting the Conditional Branch Predictor (ASPLOS 2024, full paper)](https://cseweb.ucsd.edu/~dstefan/pubs/yavarzadeh:2024:pathfinder.pdf)
- [Pathfinder project page](https://pathfinder.cpusec.org/)
- [Pathfinder reference implementation (GitHub)](https://github.com/hoseinyavarzadeh/Pathfinder_Attack)
- [ACM proceedings entry (DOI 10.1145/3620666.3651382)](https://dl.acm.org/doi/abs/10.1145/3620666.3651382)
