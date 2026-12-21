# Registry hive cell corruption LPE (CVE-2023-23420)

> A use-after-free of a key-node cell in the Windows registry's transactional key-rename path, corrupting hive cell/bin structures from user mode for a fully reliable, data-only LPE to SYSTEM.

## Mechanism

!!! note
    Why it works: a registry hive is a self-contained object database. Keys (`_CM_KEY_NODE`), values (`_CM_KEY_VALUE`), subkey indexes (`_CM_KEY_INDEX`) and security descriptors all live as *cells* inside 4 KiB-aligned *bins* (`_HBIN`), and they reference each other only by 32-bit *cell indexes*, never by raw pointers. The kernel translates an index to a virtual address with `HvpGetCellPaged` via a page-table-like *cell map*. A cell's allocation state is encoded in a signed 32-bit size word that precedes it (negative = allocated, positive = free). When a transactional operation frees a key-node cell but leaves a stale reference to it inside its parent's subkey list, the freed cell index keeps being dereferenced as a live `_CM_KEY_NODE`. Because the corruption lives *inside the hive's own self-referential graph*, it can be driven entirely through documented registry syscalls.

CVE-2023-23420 is the "multiple issues with subkeys of transactionally renamed registry keys" bug from Mateusz Jurczyk's *Windows Registry Adventure*. It is classified by Microsoft as CWE-416 (Use After Free), CVSS 7.8 (AV:L/AC:L/PR:L). The transacted rename machinery left the renamed key's subkeys in an inconsistent state, so a freed key-node cell remained referenced after the transaction.

## Walkthrough

The bug lives in the **transacted key rename** path. Conceptually:

```
1. Create key  HKCU\A  with a subkey  HKCU\A\sub
2. Open a registry transaction (KTM) and call the transacted rename
   on A (or its subkey) so that prepare/commit leaves the subkey's
   key-node cell freed, while A's subkey index list still points at it.
3. After the transaction settles, the freed cell index is reused for
   a new, attacker-shaped cell -> classic type-confusion / UAF.
```

Cell indexes decompose like a CPU page table, which is why an *out-of-bounds* or attacker-controlled index can be made to land inside chosen kernel memory:

```
index = [ Storage (1 bit) | Directory (10) | Table (9) | Offset (12) ]
            stable/volatile   cell-map dir    table       in-bin
```

!!! warning
    These problems were "so deep and affected such fundamental aspects of the registry" that CVE-2023-23420 and the sibling CVEs **CVE-2023-23421 / 23422 / 23423** were fixed by *completely removing support for transacted key rename operations*. Do not treat the rename path as still present on patched builds.

A key property that makes this class attractive: the corruption is expressed in the hive's own data, so its effects are observable through standard registry tooling (`regedit`, `reg query`) — useful for building a debuggable, reproducible exploit rather than a fragile pool-grooming chain.

??? example "From hive corruption to data-only SYSTEM (conceptual, per Project Zero #8)"
    1. Use the UAF/type-confusion to obtain a `_CM_KEY_VALUE` whose `Data` cell index is attacker-controlled.
    2. Corrupt `_HHIVE.Storage[].Length` (set to `0xFFFFFFFF`) so the cell-index bounds check in the translation path no longer constrains reads/writes.
    3. Craft synthetic `_HMAP_ENTRY` structures inside the `_CMHIVE` so out-of-bounds indexes resolve to chosen kernel addresses.
    4. Leak `ntoskrnl.exe` base via `_CMHIVE` function pointers (`GetCellRoutine`, `ReleaseCellRoutine`, `Allocate`, `Free`) -> KASLR bypass.
    5. Walk the `_EPROCESS` list, copy the System token into the attacker's `_EPROCESS.Token` — a pure data-only privilege escalation, no shellcode, no CFG/kCET concerns.

For the generic hive-corruption-to-R/W primitive used in step 1-5, see `registry-hive-memory-corruption-arbitrary-r-w`.

## Detection

- A user-mode process opening a registry transaction and issuing key renames, followed by anomalous registry layouts, is a useful behavioral signal (the trigger is API/syscall-only).
- On patched systems the transacted-rename code path is gone, so its use indicates an unpatched target.

## Mitigation

- Apply the March 2023 Patch Tuesday update; CVE-2023-23420 and siblings are remediated by removing transacted key rename support entirely.

## References

- [The Windows Registry Adventure #8: Practical exploitation of hive memory corruption](https://projectzero.google/2025/05/the-windows-registry-adventure-8-exploitation.html)
- [The Windows Registry Adventure #1: Introduction and research results](https://projectzero.google/2024/04/the-windows-registry-adventure-1.html)
- [CVE-2023-23420 Detail — NVD](https://nvd.nist.gov/vuln/detail/CVE-2023-23420)
