# Extracting BitLocker keys from a TPM (LPC/SPI bus sniffing, TPM-only mode)

> In default TPM-only mode, BitLocker's Volume Master Key is unsealed by the TPM and sent to the CPU in the clear over the LPC/SPI bus, where a bus sniffer can capture it.

## Mechanism

!!! note "Invariant: a sealed secret is only protected up to the wire it travels on"
    BitLocker chains three keys: the **FVEK** encrypts the disk, the **VMK** encrypts the
    FVEK, and **protectors** encrypt the VMK. In the default **TPM-only** configuration the
    sole protector is the TPM: at boot the TPM checks platform measurements (PCRs) and, if
    they match the sealing policy, **unseals the VMK** so Windows can boot with no user
    interaction.

    The security claim of a TPM is that the VMK is never exposed unless platform state is
    trusted. But a discrete TPM is a *separate chip* connected to the CPU over an external
    bus — historically **LPC** (33 MHz, signals LFRAME#, LCLK, LAD[0:3], LRESET#) and on
    newer boards **SPI**. The TPM seals data *at rest inside the chip*, but when it returns
    the unsealed VMK it transmits the plaintext over that bus. **The trust boundary ends at
    the chip's pins.** TPM-only mode adds no second secret, so an attacker who can probe the
    bus passively reads the VMK as it crosses — no fault, no glitch, by design. The broken
    invariant is *"only trusted software ever sees the VMK"*: anyone on the wire sees it too.

    Adding a **TPM+PIN** protector breaks the attack: the PIN is mixed into the unseal so the
    TPM will not release the VMK without a secret the attacker does not have on the bus.

## Walkthrough

Public technique from Pulse Security (TPM1.2 over a logic analyzer; TPM2.0 over an FPGA).
Representative, illustrative fragments only — exact values below are quoted from that writeup.

1. **Tap the bus.** Solder fly leads to an LPC debug header or directly to the TPM pads:
   `GND, LCLK, LFRAME#, LRESET#, LAD[0:3]`. (On SPI boards: CLK, CS, MISO/MOSI.)

2. **Capture during boot.** For TPM1.2, Pulse Security used a DSLogic Plus logic analyzer;
   for TPM2.0 (Surface Pro 3) a ~$40 Lattice iCEstick FPGA running a modified
   `lpc_sniffer_tpm` bitstream, filtered to the relevant TPM register address so the ring
   buffer does not overflow.

3. **Locate the VMK in the trace.** The VMK is read out of the TPM data FIFO; the writeup
   filters the captured `[address][data][rw]` records and reassembles the bytes. The VMK in
   the TPM response is prefixed by a recognizable header pattern, e.g.:

   ```text
   2c0000000100000003200000   # header preceding the 32-byte VMK
   ```

   ```bash
   # illustrative reassembly from the FPGA UART log (per Pulse Security)
   cut -f2 -d"'" log | grep '24..00$' \
     | perl -pe 's/.{8}(..)..\n/$1/' \
     | grep -Po "2c0000000100000003200000(..){32}"
   # -> 9a126146b5b285c93f7c4bcd372f91d0181fe7eddc44e588459ebdb244d97baa
   ```

4. **Recover the FVEK and decrypt the volume.** With the VMK in hand, pull the encrypted FVEK
   (nonce + MAC + ciphertext) from the volume metadata and decrypt it, then mount:

   ```bash
   ./dislocker-metadata -V surface_pro.img -o $((1492992*512))   # extract encrypted FVEK
   # decrypt FVEK with VMK (libbde / dislocker), then:
   bdemount -k <FVEK> -o $((1492992*512)) surface_pro.img /mnt/bitlocker
   mount -o ro /mnt/bitlocker/bde1 /mnt/ntfs
   ```

   ??? example "Why TPM-only is the prerequisite"
       Because no PIN is mixed in, the TPM unseals the VMK automatically on every boot. The
       attacker just powers the target and records — there is no secret to brute-force and no
       user interaction to defeat. TPM+PIN, smart card, or startup-key modes remove this free
       unseal.

## Detection

- **Audit the protector configuration**, not just "BitLocker = On". Enumerate protectors and
  flag TPM-only volumes:

  ```text
  manage-bde -protectors -get C:
  # "TPM" only (no "TPM And PIN" / "Numerical Password" PIN) => sniffable
  ```

- **Physical tamper evidence.** Bus sniffing requires opening the chassis and soldering or
  clipping onto TPM/LPC/SPI pins; tamper-evident seals and chassis-intrusion switches help
  detect access.
- **Prefer fTPM where appropriate.** A firmware TPM in the SoC has no exposed external bus to
  clip onto, removing the LPC/SPI sniff surface (it shifts the threat to other attacks).

## Mitigation

- **Add a pre-boot secret: TPM+PIN** (or startup key / smart card). This is the primary fix —
  Microsoft and every public writeup recommend it; the PIN prevents automatic VMK release.
- **Enable TPM bus / parameter encryption.** TPM 2.0 supports encrypted sessions (HMAC +
  parameter encryption) between CPU and TPM so the VMK does not cross the bus in plaintext;
  newer Windows/firmware can negotiate this.
- **Use fTPM / Pluton-class integrated TPMs** that have no externally probeable bus.
- **Combine with full pre-boot authentication** for high-value endpoints so a stolen, sealed
  device yields nothing without the user secret.

This is the same trust-boundary-at-the-pins problem exploited by interposer attacks; see
[tpm-genie-interposer-attacks-against-the-trusted-platform.md](tpm-genie-interposer-attacks-against-the-trusted-platform.md)
and the timing/lattice side in
[tpm-fail-tpm-meets-timing-and-lattice-attacks.md](../sidechannel/tpm-fail-tpm-meets-timing-and-lattice-attacks.md).

## References

- [Pulse Security — Extracting BitLocker keys from a TPM](https://pulsesecurity.co.nz/articles/TPM-sniffing)
- [SySS-Research — icestick-lpc-tpm-sniffer (FPGA LPC sniffing tool)](https://github.com/SySS-Research/icestick-lpc-tpm-sniffer)
- [SCRT Team Blog — TPM sniffing](https://blog.scrt.ch/2021/11/15/tpm-sniffing/)
