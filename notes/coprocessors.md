# Coprocessors and Their Trust Boundaries

*Independent research notes compiled from public sources — Apple's "Apple
Platform Security" guide, XNU public source releases, the iPhone Wiki, and
published conference research. No Apple proprietary material is reproduced
here.*

## Why coprocessors matter to platform security

A modern iPhone SoC is not one processor running one OS. It is a federation
of specialised cores, each with its own firmware, its own privileges, and a
narrow interface to the Application Processor (AP). Every one of those
interfaces is a trust boundary: code on one side must treat everything
arriving from the other side as untrusted input. Public vulnerability
history shows coprocessor firmware and AP-side coprocessor drivers are a
recurring source of privilege-escalation bugs — which is why mapping these
boundaries is core platform-security work.

## The main coprocessors

### Secure Enclave Processor (SEP)
Covered in depth in `secure-enclave.md`. The highest-value target and the
most isolated: own OS (sepOS), mailbox-only AP interface, holder of the
UID-derived key hierarchy and biometric matching.

### Baseband processor (cellular modem)
- Runs its own RTOS on a separate core (in iPhones, a Qualcomm or Intel
  modem depending on generation), with its own memory, connected to the AP
  over a shared-memory / PCIe-style interface with a driver in XNU.
- **Trust boundary:** the AP must assume the baseband — which parses
  unauthenticated over-the-air carrier traffic — may be compromised.
  Historically, remote baseband vulnerabilities were reachable from the
  network alone, which is why baseband isolation from AP memory (IOMMU /
  restricted DMA) is a first-order design property.
- The baseband has no legitimate access to user data or AP keys; its job is
  telephony signalling and data transport, terminated at the AP boundary.

### Always-On Processor (AOP) / Sensor Hub
- A low-power core that stays awake while the AP sleeps, handling sensors
  (motion coprocessor lineage: M-series motion, then AOP), "Hey Siri"
  wake-word detection, and — on Face ID devices — the TrueDepth camera path
  that feeds the SEP.
- **Trust boundary:** AOP firmware processes microphone and camera-adjacent
  data in a low-power domain. Public documentation emphasises that voice
  trigger detection happens locally, and Face ID sensor data is passed
  through to the SEP rather than processed as AP-accessible data. The AOP's
  mailbox/shared-memory interface to the AP is its attack surface, and its
  always-on nature makes its power/privacy properties security-relevant.

### Wireless / connectivity firmware (Wi-Fi & Bluetooth)
- Wi-Fi and Bluetooth run substantial firmware on their own cores (Broadcom
  lineage in many iPhone generations), parsing some of the most hostile
  input on the device: frames from any nearby radio.
- **Public research:** Project Zero's published work on over-the-air Wi-Fi
  firmware exploitation (Gal Beniamini, 2017) is the canonical public
  example: it showed firmware compromise over the air and then examined the
  firmware→AP boundary for the next escalation step — exactly the
  two-boundary analysis this note is about. Apple subsequently hardened
  that interface.
- **Trust boundary:** AP-side Wi-Fi/Bluetooth drivers must validate every
  message from firmware they cannot trust after an over-the-air compromise.

### Display / media and other accelerators
- Display controllers, image signal processors (camera ISP), video codecs,
  the Neural Engine, and the GPU each run firmware or microcode and share
  buffers with the AP, typically mediated by IOMMU (DART on Apple silicon)
  so a compromised accelerator cannot DMA arbitrarily into AP memory.
- **Trust boundary:** shared framebuffer / buffer-queue interfaces and
  firmware-update paths. The recurring public bug class is insufficient
  validation of indices, sizes, and state in AP-side drivers for these
  accelerators (IOKit user clients are the classic AP-side surface).

### Secure Element (SE) — adjacent, not on-SoC
- Apple Pay credentials live in a separate Secure Element chip with its own
  Java Card-style applets, talking to the SEP, which brokers authorisation.
  Included here because its boundary (SEP ↔ SE, NFC controller ↔ SE) is
  part of the payment trust model documented in Apple Platform Security.

## Cross-cutting attack-surface themes (from public research)

1. **Mailbox / shared-memory message parsing** — the universal coprocessor
   interface, and the universal bug location.
2. **AP-side drivers (IOKit user clients)** — historically the most
   productive public research area for privilege escalation.
3. **Firmware update and rollback** — each coprocessor has its own signed
   firmware and its own update path; a boundary is only as strong as its
   update verification.
4. **DMA containment** — IOMMU/SMMU configuration decides what a
   compromised peripheral can actually reach.
5. **Debug interfaces** — UART/JTAG-style access is fused off in production
   devices; DFU (handled by the Boot ROM, see `secure-boot-chain.md`) is
   the intentionally exposed low-level interface.

## Public research references

- Beniamini (Google Project Zero, 2017), **"Over The Air: Exploiting
  Broadcom's Wi-Fi Stack"** — public, high-level documentation of the
  Wi-Fi firmware → AP boundary problem.
- **Apple Platform Security guide** — per-coprocessor descriptions and the
  official data-flow claims for Face ID, Apple Pay, and wireless.
- **XNU public source drops** (Apple Open Source) — AP-side coprocessor
  drivers, including `AppleSEPManager` and IOKit families, in source form.
- **The iPhone Wiki** — community coprocessor / firmware documentation.

## Open research questions

- Can a complete, chip-generation-by-generation map of coprocessor mailbox
  interfaces be built solely from public XNU source and firmware metadata?
- Which AP-side drivers still accept the widest message surface from their
  coprocessor, measured by counting distinct message types in public code?
- How consistent is IOMMU coverage across accelerators on a given SoC, and
  is that observable from public device-tree data in IPSW artefacts?
