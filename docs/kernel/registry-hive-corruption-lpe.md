# Registry hive corruption LPE (CVE-2023-23423)

> One of the four transacted-key-rename registry vulnerabilities from Project Zero's *Windows Registry Adventure*; like its siblings it corrupts hive cells through the prepare/commit machinery of a KTM transaction, yielding hive memory corruption that escalates to SYSTEM.

## Mechanism

!!! note
    Why it works: registry transactions (KTM) must atomically apply structural edits — key creation, deletion, and rename — to the in-memory hive while keeping every cell index in the hive's self-referential graph consistent. A transaction has a *prepare* phase (stage the change, allocate/free cells) and a *commit* phase (make it durable). The registry's hive cell model (cells inside `_HBIN` bins, referenced by 32-bit indexes, allocation encoded in a signed size word) gives no memory-safety net: if prepare frees or re-points a cell that commit later touches — or vice versa — the hive ends up with a stale or mistyped cell index that the kernel keeps treating as a valid `_CM_KEY_NODE` / `_CM_KEY_VALUE`. CVE-2023-23423 is one of these prepare/commit consistency failures in the transacted rename code.

CVE-2023-23423 was reported as part of Project Zero issue #2394, grouped with the other transacted-rename bugs. Microsoft tracked it as a Windows Kernel elevation-of-privilege issue (CVSS 7.8, AV:L). The defining trait of the whole cluster is that the corruption is reachable *purely* through registry API/syscalls against any hive the attacker can write — no driver IOCTL or pool spray needed to trigger it.

## Walkthrough

CVE-2023-23423 is a sibling of CVE-2023-23420; both stem from transacted key rename. Where 23420 is described as "multiple issues with subkeys of transactionally renamed registry keys," the related reports cover "multiple issues in the **prepare/commit phase** of a transactional registry key rename." Conceptually:

```
1. Build a key with subkeys and (optionally) values in a writable hive.
2. Begin a KTM transaction; issue a transacted rename.
3. The prepare phase stages cell allocations/frees for the rename.
4. A flaw in prepare vs. commit ordering leaves a cell index pointing
   at a freed / wrong-typed cell once the transaction resolves.
5. Reuse that cell index for an attacker-shaped cell -> type confusion.
```

Cell-index decomposition (shared across the registry, the lever for OOB access once a cell is mistyped):

```
index = [ Storage (1 bit) | Directory (10) | Table (9) | Offset (12) ]
```

!!! warning
    Microsoft did not patch these bugs individually. CVE-2023-23420, **CVE-2023-23423**, CVE-2023-23421 and CVE-2023-23422 were all eliminated by **removing transacted key rename support entirely** — the underlying operation no longer exists on patched builds. Treat this as a historical / unpatched-target technique.

Because the four bugs share the same corruption surface (hive cells), they share the same downstream exploitation: a mistyped/freed cell is leveraged into a controlled `_CM_KEY_VALUE.Data` index, then into a KASLR bypass and arbitrary kernel read/write. See `registry-hive-cell-corruption-lpe` for the canonical write-up of the trigger and `registry-hive-memory-corruption-arbitrary-r-w` for the generic primitive.

## Detection

- KTM registry transactions combined with key-rename calls from an unprivileged process are the behavioral trigger; on patched systems the rename path is absent, so its presence implies an unpatched build.
- Hive structural anomalies (dangling subkey-list entries, mistyped cells) visible to offline hive parsers can flag post-exploitation corruption.

## Mitigation

- Apply the March 2023 Patch Tuesday update; transacted key rename was removed, closing CVE-2023-23423 and its three siblings together.

## References

- [The Windows Registry Adventure #1: Introduction and research results](https://projectzero.google/2024/04/the-windows-registry-adventure-1.html)
- [The Windows Registry Adventure #8: Practical exploitation of hive memory corruption](https://projectzero.google/2025/05/the-windows-registry-adventure-8-exploitation.html)
