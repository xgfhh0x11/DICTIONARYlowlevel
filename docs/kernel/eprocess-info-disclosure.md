# EPROCESS info disclosure (CVE-2021-31955)

> An information-disclosure bug in `ntoskrnl.exe`'s SuperFetch handling: `NtQuerySystemInformation(SystemSuperfetchInformation)` with the `SuperfetchPrivSourceQuery` class returns kernel `EPROCESS` addresses to unprivileged callers, defeating KASLR and locating the process security token.

## Mechanism

!!! note "Invariant: a SuperFetch query class returns raw kernel pointers without redaction"
    `NtQuerySystemInformation` is the undocumented user-mode entry point into a large family
    of kernel "system information" classes. One of them, `SystemSuperfetchInformation`
    (class 79), is the interface SuperFetch / `sysmain` uses to introspect memory-manager
    state. Inside it are sub-queries selected by a `SUPERFETCH_INFORMATION` header; the
    relevant sub-class here is **`SuperfetchPrivSourceQuery`**.

    The invariant being violated is *kernel-pointer secrecy across the user/kernel boundary*.
    Windows normally takes pains to keep kernel virtual addresses out of structures returned
    to low-integrity / non-admin callers, precisely because those addresses are the seed for
    bypassing **KASLR** (kernel ASLR). But the `SuperfetchPrivSourceQuery` result records a
    "private source" entry for each tracked memory source, and for process-backed sources
    that entry embeds the kernel address of the owning **`EPROCESS`** object. As Kaspersky's
    analysis of the in-the-wild PuzzleMaker chain put it:

    > "data returned by the `NtQuerySystemInformation` function for the SuperFetch
    > information class `SuperfetchPrivSourceQuery` contains EPROCESS kernel addresses for
    > currently executed processes."

    No special privilege is required, so any sandboxed process (e.g. a compromised renderer)
    can read out the `EPROCESS` pointer of arbitrary running processes — including its own
    and the `System` process. Once one valid kernel object address is known, the attacker has
    a fixed anchor in the non-paged pool / process space: relative offsets reach the
    process **`Token`** pointer (the classic token-stealing target) and, combined with a
    separate write primitive, the `PreviousMode` byte in `KTHREAD`. CWE-200: exposure of
    sensitive information to an unauthorized actor.

## Walkthrough

This bug was used in the wild as the info-leak stage of the **PuzzleMaker** chain (paired
with the CVE-2021-31956 NTFS pool overflow). The flow below is conceptual and for
authorized research / detection engineering only.

!!! warning "This is a leak, not a write"
    CVE-2021-31955 gives no memory corruption by itself. It is the KASLR-defeat /
    object-locator half of a chain; a second primitive (the NTFS overflow in PuzzleMaker)
    supplies the kernel write that actually flips privileges.

1. Issue the SuperFetch query. The caller fills a `SUPERFETCH_INFORMATION` header selecting
   `SuperfetchPrivSourceQuery` and calls the native API directly:

   ```c
   // Undocumented; resolved from ntdll. Class 79 == SystemSuperfetchInformation.
   typedef NTSTATUS (NTAPI *PNtQuerySystemInformation)(
       ULONG  SystemInformationClass,
       PVOID  SystemInformation,
       ULONG  SystemInformationLength,
       PULONG ReturnLength);

   SUPERFETCH_INFORMATION info = {0};
   info.Version = SUPERFETCH_VERSION;     // expected version stamp
   info.Magic   = SUPERFETCH_MAGIC;
   info.InfoClass = SuperfetchPrivSourceQuery;
   info.Data    = privSourceBuffer;       // receives PF_PRIVSOURCE_QUERY_REQUEST entries
   info.Length  = sizeof(privSourceBuffer);

   NtQuerySystemInformation(/*SystemSuperfetchInformation*/79,
                            &info, sizeof(info), &retLen);
   ```

   Expected result: `STATUS_SUCCESS` and a buffer of per-source records.

2. Parse the returned private-source records. For process-backed sources the record carries
   the kernel virtual address of the corresponding `EPROCESS`. Match on the source/PID you
   care about (your own process, or `System` = PID 4) and read out its `EPROCESS` pointer.

   ```text
   [+] SuperfetchPrivSourceQuery returned N sources
   [+] EPROCESS(self)   = 0xffff... 
   [+] EPROCESS(System) = 0xffff...
   ```

3. Use the leaked pointer as a KASLR anchor. With a known `EPROCESS` base and the
   build-specific field offsets you can compute the address of:
   - `EPROCESS.Token` (the `_EX_FAST_REF` to the process `_TOKEN`) — for token theft, and/or
   - the owning `ETHREAD`/`KTHREAD` to reach the `PreviousMode` byte.

4. Combine with a write primitive (in PuzzleMaker, CVE-2021-31956). Two documented
   post-exploitation routes:
   - **Token stealing**: overwrite the sandboxed process `Token` `_EX_FAST_REF` with the
     `System` process token pointer, inheriting SYSTEM rights.
   - **PreviousMode technique**: zero a thread's `KTHREAD.PreviousMode` so that
     `NtReadVirtualMemory`/`NtWriteVirtualMemory` from that thread are treated as
     KernelMode, giving a general kernel read/write that PuzzleMaker used to inject a module
     into the `System` process. Kaspersky noted the exploit "uses a rarely used 'PreviousMode'
     technique instead" of plain token swapping.

??? example "Why an EPROCESS leak is so valuable"
    A single legitimate kernel object address breaks the assumption KASLR depends on. From
    one `EPROCESS` you can walk `ActiveProcessLinks` to enumerate every process object, reach
    the SYSTEM token, and turn a constrained write into a full SYSTEM privilege escalation —
    no separate kASLR brute-force or side channel needed.

## Detection

- Non-system, low-integrity processes calling `NtQuerySystemInformation` with
  `SystemInformationClass == SystemSuperfetchInformation (79)` and the
  `SuperfetchPrivSourceQuery` sub-class are highly suspicious — legitimately this is the
  province of `sysmain`/SuperFetch.
- Pair detections: a SuperFetch query immediately followed by NTFS / pool manipulation, or
  by `NtReadVirtualMemory`/`NtWriteVirtualMemory` from a thread whose `PreviousMode` changed,
  fits the PuzzleMaker pattern.

## Mitigation

- Microsoft patched CVE-2021-31955 in the June 2021 Patch Tuesday update; apply the
  ntoskrnl fix so SuperFetch private-source results no longer expose `EPROCESS` addresses.
- Defense in depth: kernel-pointer redaction for non-admin callers, and exploit mitigations
  (HVCI, KDP) that harden the write half of such chains.

## References

- [NVD - CVE-2021-31955](https://nvd.nist.gov/vuln/detail/CVE-2021-31955)
- [Securelist (Kaspersky): PuzzleMaker attacks with Chrome zero-day exploit chain](https://securelist.com/puzzlemaker-chrome-zero-day-exploit-chain/102771/)
- [AttackerKB - CVE-2021-31955](https://attackerkb.com/topics/NQpSb1TpCN/cve-2021-31955)
