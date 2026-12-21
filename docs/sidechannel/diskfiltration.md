# DiskFiltration

> Air-gap acoustic exfiltration that encodes data in hard-disk actuator seek noise — no speakers required — read by a nearby smartphone.

## Mechanism

On a compromised, speakerless air-gapped machine, malware issues intentional **seek** operations that move the HDD actuator arm; the mechanical motion radiates acoustic noise concentrated in a narrow band.

!!! note
    The most informative region in Guri et al.'s experiments (Ben-Gurion University) is **~2080 Hz**, corresponding to a ~0.48 ms track-to-track seek time. Binary data is **On-Off Keying (OOK)** modulated: a '1' is the presence of seek-generated acoustic carrier energy, '0' its absence, over symbol periods of ~0.3 s. This bypasses the no-speaker assumption that defeats prior acoustic air-gap channels.

## Walkthrough

1. **Stage.** Malware collects exfil data (passwords, keys, keylog).
2. **Emit.** To send a '1', run a burst of seek operations (synchronized I/O across distant tracks) raising acoustic energy near the carrier band; for '0', keep the disk quiescent.
3. **Receive.** A smartphone within ~2 m (6 ft) records the audio.
4. **Decode.** Bandpass around ~2080 Hz, threshold OOK symbols at the ~0.3 s rate, and decode.

Demonstrated effective bit rate: **3 bit/s (180 bits/min, ~10,800 bits/hour)** at near-0% BER, validated across internal/external HDDs and chassis.

## Detection

Requires a nearby receiver (~2 m) in a relatively quiet environment; abnormal sustained seek activity is a behavioral signal.

## Mitigation

Hardware — replace HDDs with SSDs (no moving actuator); acoustic enclosures/dampening; noise monitors at target frequencies; acoustic jamming. Software/procedural — restrict/monitor processes with intensive seek patterns; keep receivers out of proximity (zoning).

## References

- [DiskFiltration: Data Exfiltration from Speakerless Air-Gapped Computers via Covert Hard Drive Noise (arXiv:1608.03431)](https://arxiv.org/pdf/1608.03431)
- [DiskFiltration — BGU Cyber project page](https://cyber.bgu.ac.il/diskfiltration-data-exfiltration-speakerless-air-gapped-computers-covert-hard-drive-noise/)
