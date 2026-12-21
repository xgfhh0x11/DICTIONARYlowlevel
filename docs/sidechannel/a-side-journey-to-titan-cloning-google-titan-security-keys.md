# A Side Journey to Titan (CVE-2021-3011) - cloning Google Titan Security Keys

> NinjaLab extracted the long-term ECDSA private key from the NXP A700X secure element inside Google's Titan Security Key by capturing its electromagnetic emanations during U2F signatures, allowing a clone of the second factor.

## Mechanism

!!! note "Why it works"
    A FIDO U2F key authenticates by computing an **ECDSA signature** inside a secure
    element — here, the NXP A700X (a member of the NXP P5x / SmartMX smartcard family).
    Every ECDSA signature uses a fresh secret random **ephemeral key (nonce) k**, and the
    long-term private key `d` is mathematically recoverable if an attacker learns even a
    few bits of `k` across many signatures (a *partial-nonce* lattice attack).

    The leak comes from physics: as the secure element performs the scalar multiplication
    `k·G` on the elliptic curve, the switching of its logic gates produces tiny
    **electromagnetic (EM) emanations** that are correlated with the value of `k` being
    processed. By placing an EM probe over the chip and recording many signing operations,
    NinjaLab recovered partial information about each nonce. Those partial nonces were then
    fed into a **lattice-based key-recovery** algorithm (a hidden-number-problem solver),
    which reconstructs the full static private key `d`. With `d` extracted, the attacker
    can produce a functional **clone** of the U2F device for that account — the relying
    party cannot distinguish the clone from the original.

## Walkthrough

The attack is invasive but uses standard EM side-channel tooling. It does **not** require
chip decapsulation for the analysis itself, but it does require opening the plastic case
to expose the secure element and long physical possession of the key.

1. **Open the device and locate the chip.** Hot-air the casing apart to expose the NXP
   A700X package and bring an EM probe close to the die surface.

2. **Acquire side-channel traces.** Drive the key through repeated U2F authentication
   requests while recording EM during the ECDSA signature. NinjaLab reports:

   ```text
   Rhea (NXP J3D081 JavaCard, profiling device):  ~4,000 traces  (~4 hours)
   Google Titan Security Key (target):            ~6,000 traces  (~6 hours)
   ```

3. **Profile / cluster the leakage.** Use unsupervised machine learning on the traces to
   classify the partial-nonce information leaked during the scalar multiplication. The
   profiling device (Rhea), which shares the same secure-element family, is used to build
   the leakage model before attacking the real Titan.

4. **Recover the key via lattice attack.** Feed the recovered partial nonces and their
   corresponding signatures into a lattice (hidden-number-problem) solver to reconstruct
   the full ECDSA private key `d`.

5. **Clone.** Load `d` into a programmable device that speaks U2F; it now authenticates as
   the victim's second factor.

??? example "Affected devices (share the vulnerable NXP secure element)"
    ```text
    Google Titan Security Key  (all versions, USB-A/USB-C/NFC/BLE)
    Yubico YubiKey NEO         (legacy / discontinued)
    Feitian FIDO keys          (e.g. K9, K13, K21, K40)
    Several NXP J-series JavaCard smartcards
    ```

!!! warning "Threat model and limitations"
    This is a **targeted, well-resourced** attack, not a remote one. The adversary needs
    physical possession of the victim's key for several hours, must open the casing, and
    needs lab EM equipment (oscilloscope + probe). The user can detect tampering (the case
    must be reopened/reglued) and can revoke the second factor. The clone only works until
    the victim removes that credential from the account.

## Detection

Physical tampering is the primary indicator: the casing must be opened and reassembled.
Users who notice damage to a key should revoke and replace it. At the account level,
unexpected authentication events from a known-lost or known-tampered key indicate a clone.

## Mitigation

- **Revoke and re-enroll** any U2F key suspected of prolonged out-of-sight access.
- Register **multiple independent second factors** so loss/clone of one does not strand the
  account, and prefer keys built on newer, certified secure elements.
- NinjaLab notes that more recent NXP families (P60/SmartMX2, P70/SmartMX3, with their
  Common Criteria certifications) are **not** impacted by this specific leakage.

## References

- [A Side Journey to Titan — NinjaLab (Victor Lomné, Thomas Roche)](https://ninjalab.io/a-side-journey-to-titan/)
