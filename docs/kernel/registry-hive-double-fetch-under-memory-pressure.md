# Registry hive double-fetch under memory pressure (CVE-2024-43641)

> A False-File-Immutability / double-fetch class against Windows registry hives: the kernel validates a hive page once, then re-reads it after it has been paged out, letting an attacker-controlled network-backed file return different bytes on the second fetch and corrupt hive state.

## Mechanism

!!! note
    Why it works: Windows assumes that a file opened *without* `FILE_SHARE_WRITE` cannot be mutated underneath it — Gabriel Landau named this faulty assumption **False File Immutability (FFI)**. The assumption breaks when the file lives on attacker-controlled network storage (an SMB share or a Cloud Filter / network redirector provider). Registry hives are not held as one contiguous mapping — they are paged in cell-by-cell from their backing file through the cell map. Under **memory pressure**, pages the kernel already validated can be evicted and **re-read from the backing file on the next access**. If validation ("check the bin/cell header is sane") and use ("trust those fields and operate on the cell") read the file in two separate fetches, a malicious server can serve benign data during the check and malicious data during the use — a classic **double-fetch**, but across a page fault rather than across user/kernel memory.

CVE-2024-43641 is a Windows Registry elevation-of-privilege vulnerability (CVSS 7.8, AV:L; Microsoft classifies the root cause as CWE-190, integer overflow/wraparound in reference counting). It belongs to the same hive-loading / file-backing problem area that Mateusz Jurczyk explored in the *Windows Registry Adventure*, where remote-share hive loading is explicitly called out as double-fetch–prone.

!!! warning
    Attribution nuance: per Project Zero, the concrete *"double-fetch while loading hives from remote network shares"* example is **CVE-2024-43452**, and CVE-2024-43641 is described there as an integer-overflow-in-refcounting issue addressed gradually across the registry code between April 2023 and November 2024. The two are closely related members of the same hive-backing weakness cluster; this note covers the double-fetch-under-memory-pressure technique generally and flags which specific CVE a given detail comes from. Do not over-claim a single CVE for the whole class.

## Walkthrough

Conceptual reproduction path for an FFI / double-fetch hive attack (illustrative, based on public disclosure — not a weaponized chain):

```
1. Stage a large hive file (~hundreds of MB) on attacker storage so that
   loading it forces real paging activity.
2. Serve it via a malicious SMB server (or a Cloud Filter / network
   redirector provider) that can return DIFFERENT bytes per read request.
3. NtLoadKey* the hive. The kernel validates bin/cell headers as it
   pages cells in.
4. Drive heavy memory pressure so already-validated hive pages are
   evicted from the working set.
5. On the kernel's re-read of an evicted page, the malicious server
   returns mutated header fields (e.g. a size/length/refcount that
   passes no second check) -> the "use" operates on bytes the "check"
   never saw.
```

The mutated field is what turns a benign re-read into corruption. In the integer-overflow flavour (CVE-2024-43641, CWE-190), the targeted field is a **reference count** that can be wrapped to provoke a premature free and a use-after-free of the associated cell/security-descriptor.

??? example "Why the SMB / Cloud Filter angle matters"
    A local NTFS-backed hive cannot be mutated mid-read by an unprivileged attacker, so the immutability assumption holds. A *network*-backed file removes that guarantee: the server, not the kernel's page cache, is authoritative for re-read content. Landau's original FFI demonstrations (e.g. *ItsNotASecurityBoundary* against Code Integrity catalogs) exploit the same check-then-page-out-then-reuse pattern on a different file type; j00ru applied the class to registry hives.

Once corruption is achieved, the downstream is the familiar hive path: a freed/mistyped cell -> controlled `_CM_KEY_VALUE.Data` index -> KASLR bypass via `_CMHIVE` pointers -> arbitrary kernel R/W -> token theft. See `registry-hive-memory-corruption-arbitrary-r-w`.

## Detection

- A non-admin process calling `NtLoadKey*` on a hive whose path resolves to a remote share / network redirector is a strong signal; legitimate hive loads are overwhelmingly local.
- Sudden, deliberate memory-pressure generation coincident with a network hive load is anomalous.

## Mitigation

- Apply the relevant Patch Tuesday updates (CVE-2024-43641 fixed November 2024; CVE-2024-43452 in the same family). Microsoft hardened the affected hive code paths against the double-fetch / overflow.
- Defensively, treat files opened without write-sharing from network locations as still mutable: re-validate after every read or copy the content into trusted memory before use (the general FFI remediation).

## References

- [Introducing a New Vulnerability Class: False File Immutability — Elastic Security Labs](https://www.elastic.co/security-labs/false-file-immutability)
- [The Windows Registry Adventure #5: The regf file format](https://projectzero.google/2024/12/the-windows-registry-adventure-5-regf.html)
- [The Windows Registry Adventure #7: Attack surface analysis](https://projectzero.google/2025/05/the-windows-registry-adventure-7-attack-surface.html)
- [CVE-2024-43641 Detail — NVD](https://nvd.nist.gov/vuln/detail/CVE-2024-43641)
