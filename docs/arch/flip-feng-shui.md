# Flip Feng Shui

> Cross-VM attack that combines memory deduplication (to land a victim page on attacker-chosen physical memory) with Rowhammer (to flip a chosen bit in it) — corrupting a co-located VM's data such as an RSA public key or `sources.list`.

## Mechanism

!!! note "Two silent hardware/host behaviours, chained"
    Flip Feng Shui (FFS) needs two ingredients. First, **memory deduplication**
    (e.g. KSM on KVM): when the attacker VM writes a page whose contents are
    *identical* to a page in the victim VM, the host merges them into one
    copy-on-write physical page — now the attacker controls which physical frame
    backs a victim page. Second, **Rowhammer**: the attacker has already
    templated DRAM to know a cell that flips in a known direction, so by steering
    the deduplicated page onto that cell and hammering, a single chosen bit in
    the victim's page is flipped.

    The result is a **controlled, targeted** bit flip in a co-resident VM's memory
    without any software vulnerability in the victim. The attacker chooses *which*
    page (by content) and *which* bit (by template), so the corruption is precise
    — e.g. weakening an RSA modulus so the attacker can factor it, or rewriting an
    APT `sources.list`/trusted-key to install backdoored packages.

FFS generalises [Rowhammer](rowhammer.md) + [memory templating](memory-templating.md)
into a cross-VM primitive; [Drammer](drammer.md) is the mobile, deduplication-free
sibling that uses [phys-feng-shui](phys-feng-shui.md) instead.

## Walkthrough

**1. Template DRAM.** From the attacker VM, hammer to find a cell with a reliable
directional flip and learn its physical location.

```text
[*] template: flip at PA 0x..., 1 -> 0, reliable
```

**2. Deduplicate the victim page onto the flippable cell.** Write a page whose
content matches the target victim page (e.g. a known public-key page). KSM merges
them onto the attacker-positioned physical frame.

```text
[*] write page == victim content
[*] wait for KSM merge -> victim page now backed by templated frame
```

**3. Hammer and corrupt.** Hammer the neighbours to flip the chosen bit,
corrupting the victim's copy-on-write page in a controlled way.

??? example "Demonstrated payloads (USENIX Security 2016)"
    ```text
    - OpenSSH: flip a bit in an authorized RSA public key the attacker can then
      factor, enabling login.
    - GPG/APT: flip a bit in apt's trusted key / sources.list to push a
      malicious package update.
    ```

!!! warning "Deduplication is the enabler"
    Without same-content memory merging there is no way to place a *victim* page
    onto attacker-chosen physical memory. Disabling cross-VM dedup removes FFS's
    placement primitive (though local variants like Drammer use allocator reuse).

## Mitigation

- **Disable cross-tenant memory deduplication** (KSM) on multi-tenant hosts.
- **TRR / increased refresh / ECC** to deny or correct flips.
- **Guard-row isolation** schemes (e.g. [ZebRAM](zebram.md)) separate tenant rows.

## References

- Razavi et al. *Flip Feng Shui: Hammering a Needle in the Software Stack.* USENIX Security 2016 — <https://www.vusec.net/projects/flip-feng-shui/>
- *Flip Feng Shui: Rowhammering the VM's Isolation* (Black Hat EU 2016) — <https://blackhat.com/docs/eu-16/materials/eu-16-Razavi-Flip-Feng-Shui-Rowhammering-The-VMs-Isolation-wp.pdf>
