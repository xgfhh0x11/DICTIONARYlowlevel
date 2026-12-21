# SPI flash descriptor not protected (chipsec common.spi_desc)

> If software can write the SPI Flash Descriptor region, it can rewrite the per-master read/write permissions for every flash region and thereby bypass all descriptor-based protection.

## Mechanism

!!! note "The invariant"
    The **Flash Descriptor** is the first region of the SPI chip. It declares the
    region map and the **per-master access permissions** — which bus master (CPU,
    ME, GbE) may read/write which region. The controller enforces these
    permissions via the **Flash Region Access Permissions (FRAP)** register:
    `FRAP.BRRA` (read access) and `FRAP.BRWA` (write access). The whole scheme is
    only sound if the descriptor itself is immutable to the OS. The invariant is:
    *the master that runs OS code must NOT have write access to the Descriptor
    region.* If the descriptor grants the host CPU write access to region 0 (the
    descriptor) — a setting "often used for debugging" that "should not be the
    case on production systems" — then attacker ring-0 code rewrites the
    descriptor to grant itself write access to the BIOS/ME regions, collapsing
    the entire access-control model.

## Walkthrough

CHIPSEC's `common.spi_desc` checks whether the host master can write the
descriptor region via the FRAP permissions.

```text
# chipsec_main -m common.spi_desc
[x][ =======================================================================
[x][ Module: SPI Flash Region Access Permissions in Descriptor
[x][ =======================================================================
[*] FRAP   = 0x...
    BRWA (Region Write Access) = 0x..
[*] Software has no write access to Flash Descriptor
[+] PASSED: SPI Flash Descriptor is read-only to software
```

A FAIL means `FRAP.BRWA` grants the host master write access to the Descriptor
region — the attacker can rewrite region permissions and then write the BIOS
region freely.

!!! warning
    This bug undermines `spi_lock` and `bios_wp` simultaneously: even a perfectly
    locked controller is moot if the permission table that the controller
    enforces can be rewritten by the attacker.

## Detection

- CHIPSEC `common.spi_desc` FAIL = descriptor is software-writable.
- Confirm by reading FRAP and checking the host master's bit for region 0.

## Mitigation

- Production descriptors must remove host-CPU write access to the Descriptor
  region (and ideally ME/GbE regions); lock the controller with `FLOCKDN`.

## References

- [chipsec.modules.common.spi_desc module — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.spi_desc.html)
- [chipsec.modules.common.spi_lock module — CHIPSEC documentation](https://chipsec.github.io/modules/chipsec.modules.common.spi_lock.html)
