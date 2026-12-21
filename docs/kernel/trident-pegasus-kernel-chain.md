# Trident / Pegasus kernel chain (CVE-2016-4655, CVE-2016-4656)

> The kernel half of NSO Group's "Trident" iOS zero-day chain (Pegasus): a kernel information leak feeds a kernel memory-corruption bug to defeat KASLR and silently jailbreak the device.

## Mechanism

!!! note
    "Trident" is a three-bug chain disclosed by Citizen Lab and Lookout in 2016 after a
    spear-phishing attempt against a UAE human-rights defender ("the Million Dollar
    Dissident"). A Safari WebKit bug gives initial code execution; two kernel bugs then
    cross the user/kernel boundary. The kernel invariant broken is **memory safety under
    KASLR**: an info leak removes the secret (the kernel's randomized base), and a
    corruption bug then turns user-controlled input into kernel write capability.

The canonical CVE assignment:

- **CVE-2016-4657** — memory corruption in **WebKit / JavaScriptCore**, reachable from a
  link opened in Safari; gives the initial in-sandbox code execution.
- **CVE-2016-4655** — a **kernel information leak** (kernel base mapping disclosure) that
  lets the attacker compute the kernel's location in memory, i.e. a
  **[KASLR](../mitigation/kernel-address-space-layout-randomization.md)** bypass
  (**[information leak / memory disclosure](../primitive/information-leak-memory-disclosure.md)**).
- **CVE-2016-4656** — **kernel memory corruption** (32- and 64-bit iOS) that, given the
  leaked base, yields arbitrary kernel read/write and lets Pegasus silently jailbreak the
  device and install its surveillance payload.

## Walkthrough

High-level chain from the public Lookout/Citizen Lab analyses. No exploit code, offsets, or
gadget chains are reproduced.

1. **Entry (CVE-2016-4657).** The target taps a spear-phishing link; Safari loads attacker
   JavaScript that triggers the WebKit/JavaScriptCore memory-corruption bug to gain code
   execution inside the browser sandbox.

2. **Defeat KASLR (CVE-2016-4655).** From that foothold the stage-2 code triggers the
   kernel information leak to recover the kernel base address, then computes the KASLR
   slide so subsequent kernel targets resolve to real addresses.

3. **Kernel corruption to R/W (CVE-2016-4656).** With addresses known, the kernel
   memory-corruption bug is driven to obtain arbitrary kernel read/write.

??? example "Conceptual chain"
    ```text
    Safari WebKit RCE (CVE-2016-4657)
        --> kernel info leak (CVE-2016-4655) --> kernel base / KASLR slide
        --> kernel memory corruption (CVE-2016-4656) --> kernel R/W
        --> escalate privileges, disable code-signing safeguards --> jailbreak + implant
    ```

4. **Jailbreak + persistence.** The stage-2 binary determines the kernel location,
   escalates its own privileges, disables safeguards (including code-signing enforcement),
   and installs the tooling needed to run Pegasus. Lookout notes the same stage-2 logic is
   reused both to perform the full kernel exploit and to detect/patch an already-jailbroken
   device.

## Detection

- **Patch-state / version:** any iOS earlier than 9.3.5 on affected hardware is vulnerable;
  inventory and flag out-of-date devices.
- **MDM / network indicators:** the historical Pegasus stage-1 fetch used specific
  attacker-controlled domains and a malicious link delivered by SMS/iMessage; threat-intel
  IOCs (domains, URL patterns) from Lookout/Citizen Lab can be matched at the network edge.
- **Device forensics:** unexpected jailbreak artifacts, code-signing/AMFI bypass evidence,
  and unknown launch daemons/dylibs are post-exploitation signals on iOS forensic images
  (e.g. via MVT-style analysis).
- **Behavioral:** Safari-triggered crashes or anomalous WebContent process behavior around
  the time a suspicious link was opened.

## Mitigation

- **Patch:** Apple released **iOS 9.3.5 on 25 August 2016**, fixing all three CVEs; keeping
  iOS current is the primary mitigation.
- **Platform hardening (later iOS):** subsequent releases added/strengthened KTRR/KIP,
  Pointer Authentication (PAC), and **Lockdown Mode** to shrink the WebKit→kernel attack
  surface and make info-leak + corruption chains harder to assemble.
- **Operational:** avoid opening untrusted links; for high-risk users enable Lockdown Mode
  and keep automatic updates on; deploy mobile threat-defense/MDM with up-to-date Pegasus
  IOCs.

## References

- [The Million Dollar Dissident: NSO Group's iPhone Zero-Days Used Against a UAE Human Rights Defender — Citizen Lab](https://citizenlab.ca/research/million-dollar-dissident-iphone-zero-day-nso-group-uae/)
- [Trident Vulnerabilities: All the Technical Details in One Place — Lookout](https://www.lookout.com/threat-intelligence/article/trident-pegasus-technical-details)
- [CVE-2016-4656 — NVD](https://nvd.nist.gov/vuln/detail/cve-2016-4656)
- [CVE-2016-4655 — NVD](https://nvd.nist.gov/vuln/detail/CVE-2016-4655)
