# BaseSpec: Comparative Analysis of Baseband Software and Cellular Specifications for L3 Protocols

> A static methodology that extracts L3 message structures from baseband firmware and diffs them against the 3GPP specification; the mismatches pinpoint developer errors and parsing bugs, including two critical over-the-air RCE 0-days.

## Mechanism

!!! note
    Cellular baseband processors parse attacker-reachable Layer 3 (L3) signalling
    messages (MM/CC/RR/GMM/SM, etc.) defined by the 3GPP specification. Each message
    type has a *standardized* structure — mandatory fields, optional Information
    Elements (IEs) keyed by Information Element Identifier (IEI), and length rules.
    The core insight of BaseSpec is that this standard structure is **ground truth**:
    the specification tells you exactly how each message *should* be decoded, so any
    place where the firmware's embedded decoder tables disagree with the spec is a
    candidate bug. A field the firmware treats as longer than the spec allows, an IE
    with a missing bounds check, or a length the decoder trusts without validation
    is precisely the kind of mismatch that turns a malformed downlink message into a
    memory-safety violation. Because L3 messages arrive over the air before
    authentication on many message types, a parsing flaw here is remotely
    triggerable by a rogue base station — making mismatch-hunting a high-yield way
    to find pre-auth baseband vulnerabilities without source code.

## Walkthrough

From Kim, Kim, Park, Yun, and Kim (KAIST), NDSS 2021. BaseSpec is a *comparative*
(diff-based) analysis: it needs no symbols and no source, only the raw firmware image
and the specification text.

1. **One-time manual analysis.** Determine how the target vendor embeds L3 message
   structures in firmware (the decoder's table layout / structure encoding). This is
   done once per vendor format and then reused across images.
2. **Firmware preprocessing.** Load the baseband image with the IDAPython loader
   (`load_ida.py`): apply scatter-loading to place segments at correct addresses, then
   recover functions via linear-sweep prologue detection and pointer analysis.
3. **Extract implemented structures.** Recover the message/IE structures the firmware
   actually decodes (field types, lengths, optional vs. mandatory).
4. **Parse the specification.** Extract the standardized message structures from the
   3GPP L3 documents into a comparable representation.
5. **Compare syntactically and semantically.** Diff implemented vs. specified
   structures; emit mismatches (e.g., as CSV) for human triage.
6. **Triage mismatches into bugs.** Each mismatch is a hint: a wrong length, a missing
   bound, or an IE handled differently than the spec demands.

??? example "Reported evaluation and findings (from the paper)"
    - Evaluated **18 baseband firmware images** spanning **9 models** from one of the
      top-three vendors; found **hundreds of mismatches**.
    - From those, **9 erroneous cases**: **5 functional errors** and **4 memory-related
      vulnerabilities** — **2 of which are critical remote code execution (RCE)
      0-days**.
    - Applied to **3 models** from a *different* top-three vendor, mismatches led to a
      **buffer overflow** bug.

!!! warning
    BaseSpec finds *candidate* defects by structural divergence; not every mismatch is
    exploitable, and the one-time manual step is vendor-format-specific. It analyzes the
    L3 parsing layer statically — it does not by itself produce a weaponized end-to-end
    over-the-air exploit, and confirming reachability/exploitability of any mismatch
    still requires careful manual follow-up.

## Detection

This is an offensive *research* technique for finding baseband bugs, not an in-field
attack with a host-visible footprint. Defensively, the same diff-against-spec approach
is itself a detection method: vendors and auditors can run structural comparison across
firmware revisions to flag decoders that deviate from 3GPP. Companion dynamic tools
(emulation/fuzzing of the baseband) corroborate whether a flagged mismatch crashes.

## Mitigation

- Vendors: enforce specification-conformant length and bounds checks in L3 decoders;
  generate or validate decoder tables against the 3GPP structures rather than
  hand-coding them.
- Treat all pre-authentication downlink messages as untrusted input; harden IE parsing
  loops against over-long and out-of-range fields.
- Ship baseband firmware updates promptly; the disclosed RCE 0-days were reported to and
  fixed by the affected vendor.

## References

- [BaseSpec (NDSS 2021 page)](https://www.ndss-symposium.org/ndss-paper/basespec-comparative-analysis-of-baseband-software-and-cellular-specifications-for-l3-protocols/)
- [BaseSpec paper PDF (KAIST)](https://syssec.kaist.ac.kr/pub/2021/kim-ndss2021.pdf)
- [SysSec-KAIST/BaseSpec (GitHub)](https://github.com/SysSec-KAIST/BaseSpec)
