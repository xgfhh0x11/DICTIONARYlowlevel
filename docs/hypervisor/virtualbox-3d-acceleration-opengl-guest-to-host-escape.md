# VirtualBox 3D acceleration OpenGL (HGCM Chromium) guest-to-host escape

> A VirtualBox guest-to-host escape through the 3D-acceleration OpenGL service: the host unpacks guest-supplied Chromium/OpenGL commands tunneled over HGCM with missing bounds checks, giving an out-of-bounds read (infoleak) and a write-what-where, combined into host code execution.

## Mechanism

!!! note
    VirtualBox's "3D acceleration" tunnels OpenGL through a fork of **Chromium** (the
    distributed-OpenGL system) over **HGCM**, a simple guest→host RPC carrying integer
    and buffer arguments. The host's SharedOpenGL service *unpacks* guest-serialized GL
    commands and dispatches them. The isolation invariant is that every unpacker
    validates guest-controlled lengths/indices before touching host buffers. The bug
    class is **unchecked unpacking**: guest-controlled counts/offsets flow into host
    pointer arithmetic without bounds checks, so the guest can read or write outside
    the intended host buffers — out-of-VM accesses crossing the guest→host boundary,
    reachable from guest ring-3 because the GL pipe is exposed to the guest.

The 3D service runs in the VM-process context, so a memory-corruption primitive in
the unpacker translates directly into host process compromise.

## Walkthrough

Public reference: phoenhex "Better slow than sorry — VirtualBox 3D acceleration
considered harmful". Conceptual, already-patched chain:

1. **Infoleak (CVE-2018-3055):** `crUnpackExtendAreProgramsResidentNV`
   (`SharedOpenGL/unpacker/unpack_program.c`) calls
   `SET_WRITEBACK_PTR(20 + n * sizeof(GLuint))` with guest-controlled `n`, reading
   host heap at an arbitrary offset and leaking pointers (defeats ASLR).
2. **Write-what-where (CVE-2018-3085):** `crServerDispatchMessage`
   (`crserverlib/server_stream.c`) processes a `CR_MESSAGE_REDIR_PTR` that redirects
   to an attacker-controlled message pointer; combined with
   `CR_WRITEBACK_EXTEND_OPCODE` this yields a controlled write.
3. **Reaching the bug:** issuing `glBegin` on one HGCM client blocks message
   processing for others, clearing `allow_redir_ptr`, so crafted messages bypass the
   normal validation path and are processed after `glEnd` resumes.
4. Combine leak + write into arbitrary host read/write and pivot to host code
   execution (e.g., via the exposed `VBoxDrv` interface).

!!! warning
    Public, patched issues documented for the bug class. Exact gadget offsets and the
    full chain are omitted; this is the conceptual path.

## Detection

- Host side: VM-process crashes correlated with 3D/OpenGL (Chromium) HGCM traffic;
  ASAN builds flag OOB in the `crUnpack*`/`crServerDispatch*` unpackers.
- Behavioral: a guest emitting malformed GL command streams (huge unpack counts,
  redirect-pointer messages, unbalanced `glBegin`/`glEnd`) is anomalous for a real GL
  app.

## Mitigation

- Apply Oracle's VirtualBox advisories fixing the 3D/Chromium unpacker bugs
  (e.g. CVE-2018-3055 / CVE-2018-3085) and keep Guest Additions / host current.
- **Disable 3D acceleration** for untrusted guests — this removes the entire Chromium
  unpacker attack surface (the vendor's recommended hardening).
- Defense-in-depth: sandbox/deprivilege the VM process.

## References

- phoenhex, "Better slow than sorry – VirtualBox 3D acceleration considered harmful": https://phoenhex.re/2018-07-27/better-slow-than-sorry
- Zero Day Initiative, "VirtualBox 3D Acceleration: An accelerated attack surface": https://www.thezdi.com/blog/2018/8/28/virtualbox-3d-acceleration-an-accelerated-attack-surface
