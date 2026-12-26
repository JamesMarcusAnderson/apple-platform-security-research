# The iOS Secure Boot Chain

*Independent research notes compiled from public sources — primarily Apple's
"Apple Platform Security" guide, the iPhone Wiki, and published conference
research. No Apple proprietary material is reproduced here.*

## Architecture overview

Every stage verifies the next stage before executing it, and the root of
trust is immutable hardware. On a modern A-series / Apple silicon device the
chain is:

1. **Boot ROM (SecureROM)** — Mask ROM burned into the SoC at fabrication.
   It cannot be updated, which is both its strength (an attacker cannot patch
   the root of trust) and its risk (a Boot ROM bug is unpatchable — see
   checkm8 under *Public research*). The Boot ROM verifies the signature on
   the next stage before handing off control.
2. **LLB (Low Level Bootloader)** — First mutable stage. Initialises DRAM,
   loads and verifies iBoot. On newer SoCs some early setup was folded into
   iBoot stage 1 / iBoot itself; the LLB/iBoot split is best understood as
   "early boot" vs. "main bootloader."
3. **iBoot (stage 2)** — The main bootloader. Verifies and loads the kernel
   and the rest of the boot components (device tree, ramdisk where
   applicable, SEP firmware), enforces boot policy (e.g. recovery / DFU
   modes), and applies the personalised signature checks described below.
4. **XNU kernel** — Once loaded, the kernel initialises the Secure Enclave
   coprocessor (via the SEP's own boot, which is itself verified), starts
   `launchd`, and from there userland code signing takes over: AMFI /
   `amfid` and the code-signing subsystem enforce that only validly signed
   code runs.

The Secure Enclave Processor boots in parallel on its own verified path
(see `secure-enclave.md`); iBoot loads SEP firmware only after verifying it.

## Signature verification: Img4, personalisation, APTicket

- **Img4 format** — Boot components are wrapped in the Img4 container, which
  carries the payload plus an **IM4M manifest**. The manifest contains the
  hashes of the payload and the signing certificate chain rooted in Apple's
  hardware root of trust (the GID-key / certificate chain anchored in the
  Boot ROM).
- **Personalised signing** — A generic signed image is not enough. During a
  restore, the device sends measurements (chip ID / ECID, board ID, security
  domain, and a random **nonce**) to Apple's signing service (TSS). The
  service returns an **APTicket** (in Img4 terms, the manifest is bound to
  those device-unique values and the nonce). iBoot checks that the manifest
  matches *this* device and *this* boot session. This is the mechanism
  behind "Apple is no longer signing iOS X" — without a fresh ticket for a
  given version, that version will not boot.
- **SHSH blobs** — The saved personalised ticket for a specific device +
  firmware version. Because tickets are nonce- and device-bound, a saved
  blob alone is generally not replayable on modern devices; historically
  blobs mattered more on older, pre-nonce-hardened hardware.

## Rollback protection

- **Nonce / apnonce** — Each boot/restore generates fresh randomness that is
  mixed into the ticket request, so a captured ticket cannot simply be
  replayed to downgrade later.
- **Signing window** — Apple normally stops signing older iOS releases
  shortly after a new release, which is the practical anti-downgrade control
  most users encounter.
- **Hardware counters / fused state** — Security version information in the
  manifest and SoC state prevents substituting an older, validly signed but
  vulnerable component for a newer one in components that enforce it.

## Security properties

- **Chain of trust:** no stage executes unverified code in the normal boot
  path; compromise requires breaking a signature check, a parser bug in a
  verified stage, or the immutable Boot ROM itself.
- **Device binding:** personalisation ties bootability to one physical
  device and one signing event, sharply limiting the value of leaked or
  captured firmware images.
- **Fail-closed recovery:** verification failure drops the device into
  recovery/DFU rather than booting a partially trusted state.

## Public research references

- **checkm8 (Axi0mX, 2019)** — A publicly released, unpatchable Boot ROM
  USB vulnerability affecting A5–A11 devices. Described here only at a high
  level: it demonstrated *why* an immutable root of trust cuts both ways —
  the bug could not be fixed in software on affected chips. It did not break
  the signature chain itself; devices still would not boot unsigned code
  without further work, and the Secure Enclave was not directly compromised
  by it.
- **Pangu Team** — Published iOS jailbreak research over many years that
  documented kernel and boot-chain internals at conferences (e.g. Black Hat,
  CanSecWest), contributing public knowledge of XNU and iBoot behaviour.
- **Apple Platform Security guide** (Apple, updated per release) — Apple's
  own authoritative public description of this chain.
- **The iPhone Wiki** — Community-maintained documentation of bootloaders,
  firmware keys (for decrypting *publicly distributed* IPSW components with
  published keys), and Img4 tooling.

## Open research questions

- How completely can the Img4 manifest verification logic be modelled from
  public IPSW artefacts alone, without a device under test?
- What is the exact division of verification work between LLB-era and
  iBoot-stage-1 code on the newest SoCs, based on public firmware diffing?
- How do boot-policy differences (recovery, DFU, RestoreOS) change which
  components are verified, and in what order, across chip generations?
