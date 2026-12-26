# The Secure Enclave Processor (SEP)

*Independent research notes compiled from public sources — primarily Apple's
"Apple Platform Security" guide and published SEP research (including the
public Black Hat work by Tarjei Mandt, Mathew Solnik and David Wang, and
community documentation of sepOS). No Apple proprietary material is
reproduced here.*

## Architecture overview

- **Separate core, separate OS** — The Secure Enclave is a dedicated ARM
  core inside the SoC running its own operating system, **sepOS** (publicly
  understood to be derived from an L4-family microkernel design). It is not
  a mode of the main Application Processor (AP); it is a peer processor
  with its own boot ROM, its own RAM region, and hardware-enforced memory
  isolation from the AP.
- **Dedicated hardware** — Public documentation describes a dedicated AES
  engine, a true random number generator, public-key accelerator (PKA),
  secure non-volatile storage support, and a memory controller path that
  encrypts SEP memory with keys the AP never sees.
- **UID and GID keys** — Each SoC is fused at manufacture with a unique
  **UID** key (unique per device, never leaves the SEP/AES engine, not
  readable by any software) and a group **GID** key shared by a device
  class. The UID is the root from which device-unique key hierarchies are
  derived; because it is never exposed, even a full AP compromise does not
  by itself reveal it.

## Communication with the Application Processor

- **Mailbox interface** — The AP and SEP communicate through a hardware
  mailbox: the AP writes a request into shared mailbox registers/memory and
  raises an interrupt; the SEP validates, services, and replies. The AP
  sends *requests and opaque handles*, not raw secrets — for example, it
  asks the SEP to unwrap or use a key identified by a handle rather than
  receiving key material.
- **Endpoint model** — sepOS exposes distinct service endpoints (key
  management, biometric matching, Apple Pay / Secure Element support,
  entitlement and anti-replay services, and others documented publicly).
  Each endpoint is a separate trust compartment inside the SEP.
- **Driver side** — On the AP, the `AppleSEPManager` kernel extension is the
  conduit; it cannot read SEP memory and has no access to SEP keys.

## Secure storage and key hierarchy

- **Effaceable storage** — A small region of NAND reserved for keys that
  must be *cryptographically erased* quickly (e.g. on remote wipe): destroying
  a key in effaceable storage renders the much larger data it protects
  unrecoverable without erasing the whole flash.
- **Class keys** — User data protection is built as a hierarchy: the UID
  combines with the user passcode (processed with a deliberately expensive
  key-derivation schedule calibrated to the device) to derive keys that
  unwrap per-class and per-file keys (the Data Protection class model).
  After first unlock, the SEP mediates which class keys are resident.
- **Anti-replay** — Monotonic counters and sealed state prevent rolling the
  SEP's stored state back to an earlier snapshot to, for example, reset
  passcode attempt counters.

## Touch ID / Face ID data path

1. The biometric sensor is paired to a specific SEP at manufacture; the
   sensor–SEP link is authenticated/encrypted with a pairing key, so a
   substituted sensor cannot inject match results.
2. Sensor data travels to the SEP, not to the AP. Templates are stored only
   inside the SEP's protected storage.
3. Matching happens inside the SEP. The AP receives only a yes/no result
   (and, on success, the SEP releases the relevant class keys / authorises
   the requested operation). Raw biometric data and templates never leave
   the Enclave — this is the central, publicly documented design claim.

## Isolation properties

- Hardware memory isolation: the AP cannot DMA into or map SEP memory.
- Independent boot: the SEP's firmware is signed and verified on its own
  chain before the AP is released from reset for normal operation.
- Minimal interface: the mailbox is the entire AP→SEP attack surface, which
  concentrates auditing effort — and means mailbox/message-parsing bugs are
  the class of SEP vulnerability public research focuses on.
- Passcode throttling lives in the SEP, so AP-level compromise cannot be
  used to bypass the escalating delays and (optionally) wipe-on-limit
  behaviour between attempts.

## Public research references

- Mandt, Solnik & Wang, **"Demystifying the Secure Enclave Processor"**
  (Black Hat USA 2016) — foundational public analysis of sepOS structure,
  the mailbox protocol, and SEP endpoints on the hardware of that era.
- **Apple Platform Security guide** — Apple's own description of UID/GID,
  effaceable storage, biometric data flow, and the SEP key hierarchy.
- Community **sepOS / SEP firmware documentation** on the iPhone Wiki,
  derived from publicly distributed firmware.

## Open research questions

- How has the SEP endpoint set changed across SoC generations when public
  sepOS firmware images are diffed structurally (endpoints added/removed)?
- What mailbox message-validation invariants can be inferred purely from
  the AP-side driver behaviour visible in public XNU source releases?
- How do SEP anti-replay counters interact with restore/update flows, based
  on observable device behaviour across public firmware versions?
