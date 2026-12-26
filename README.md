# Apple Platform Security Research

Independent security research notes and original tooling on the security
architecture of Apple platforms — the secure boot chain, the Secure Enclave,
the SoC's coprocessor trust boundaries, and the Mach-O binary format that
every executable on iOS and macOS is built from.

**Author:** James Marcus Anderson — independent security researcher,
Houston, TX. Focus: iPhone and Apple hardware / platform security.

**Scope and ethics:** This repository contains only public-knowledge
research (compiled from Apple's own *Apple Platform Security* guide, public
XNU source releases, the iPhone Wiki, and published conference research)
and an original, read-only analysis tool written for this repository. It
contains no Apple proprietary material, no leaked source code, and no
exploit code. Historical public research (e.g. checkm8) is discussed at a
high level for what it teaches about architecture — not as instructions.

## Skills demonstrated, mapped to Apple SEAR-style requirements

Security Engineering — Apple platforms roles (e.g. SEAR: Security
Engineering & Architecture) ask for depth in exactly the areas below. Each
row names where in this repo that knowledge is demonstrated.

| Area | Where it's demonstrated |
|---|---|
| Boot ROM / immutable root of trust | `notes/secure-boot-chain.md` — SecureROM's role, and why immutability cuts both ways (checkm8 as the public case study) |
| Secure boot chain analysis | `notes/secure-boot-chain.md` — Boot ROM → LLB → iBoot → XNU, stage-by-stage verification |
| Img4, personalised signing, APTicket / SHSH, rollback protection | `notes/secure-boot-chain.md` — IM4M manifests, TSS personalisation, nonce binding, signing windows |
| Secure Enclave / coprocessor security architecture | `notes/secure-enclave.md` — sepOS, mailbox interface, UID/GID key hierarchy, effaceable storage, biometric data path |
| Coprocessor trust boundaries & attack surface | `notes/coprocessors.md` — baseband, AOP/sensor hub, Wi-Fi/Bluetooth firmware, accelerators, IOMMU/DMA containment, IOKit driver surface |
| Mach-O internals | `tools/macho_inspect.py` — a working parser for thin 32/64-bit and FAT Mach-O: load commands, segments/sections, code signature, encryption info, min-OS version |
| IPSW analysis (foundations) | The boot-chain and coprocessor notes are organised around the components an IPSW actually ships (LLB, iBoot, kernelcache, SEP firmware, device trees) and how each is signed and verified; `macho_inspect.py` handles the Mach-O images those components contain |
| Systems programming in Python | `tools/macho_inspect.py` + `tests/make_sample_macho.py` — stdlib-only binary parsing with `struct`, byte-level construction of a test fixture, graceful error handling |

## Repository layout

```
.
├── README.md
├── notes/
│   ├── secure-boot-chain.md    # Boot ROM → LLB → iBoot → kernel, Img4/APTicket, rollback
│   ├── secure-enclave.md       # SEP architecture, sepOS, mailbox, secure storage, biometrics
│   └── coprocessors.md         # Baseband, AOP, wireless, accelerators — trust boundaries
├── tools/
│   ├── macho_inspect.py        # Mach-O parser (pure Python 3, stdlib only)
│   └── sample-output.txt       # Genuine captured output of the tool on the test fixture
└── tests/
    └── make_sample_macho.py    # Builds a synthetic Mach-O fixture byte-by-byte with struct
```

## The tool: `macho_inspect.py`

A pure-Python (standard library only, no dependencies) Mach-O inspector.
Given a file it reports:

- thin 32-bit / 64-bit headers, and FAT (universal) binaries with one thin
  parse per architecture slice
- CPU type/subtype, file type, header flags
- every load command, by name (`LC_SEGMENT_64`, `LC_UUID`,
  `LC_CODE_SIGNATURE`, `LC_ENCRYPTION_INFO_64`, `LC_BUILD_VERSION`,
  `LC_MAIN`, dylib commands, and the rest of the public set)
- segments and their sections for `LC_SEGMENT` / `LC_SEGMENT_64`
- code-signature presence and location, FairPlay `cryptid` state, and the
  minimum OS version from `LC_VERSION_MIN_*` / `LC_BUILD_VERSION`

It is strictly read-only: it never modifies, decrypts, re-signs, or
executes the file it inspects. Malformed input, missing files, and bad
magic are handled with a clear error message and a non-zero exit code
(1 = usage, 2 = unreadable / not Mach-O).

### Run it

```sh
# On the synthetic test fixture (build it first):
python3 tests/make_sample_macho.py
python3 tools/macho_inspect.py tests/sample.macho

# On any real Mach-O (an executable, .dylib, .app binary, kernelcache, ...):
python3 tools/macho_inspect.py <path-to-file>
```

Requires Python 3.8+; no packages to install.

## Testing

The test fixture is **synthetic**: `tests/make_sample_macho.py` constructs
a minimal 64-bit ARM64 Mach-O header byte-by-byte with `struct` — a
`__TEXT` `LC_SEGMENT_64` with one `__text` section, plus `LC_UUID`,
`LC_VERSION_MIN_IPHONEOS` (iOS 17.0), `LC_ENCRYPTION_INFO_64`
(cryptid 0), and `LC_CODE_SIGNATURE` — so the test needs no macOS toolchain
and no real Apple binary. The fixture is a header-only teaching artefact;
it is not executable and contains no code.

Test actually run (Python 3.12.3, Linux):

```sh
python3 tests/make_sample_macho.py
# wrote tests/sample.macho (264 bytes)

python3 tools/macho_inspect.py tests/sample.macho
# exit code 0 — full output in tools/sample-output.txt
```

Genuine output (identical to `tools/sample-output.txt`):

```
Mach-O 64-bit (little-endian)
  CPU type:    ARM64 (subtype 0)
  File type:   MH_EXECUTE
  Load cmds:   5 (232 bytes)
  Flags:       0x00200085
  Load commands:
    [ 0] LC_SEGMENT_64                size=152  segment __TEXT
         segment __TEXT: vmaddr=0x100000000 vmsize=0x4000 fileoff=0 filesize=16384 sections=1
           section __TEXT,__text: addr=0x100003f50 size=0x40 offset=0
    [ 1] LC_UUID                      size=24  uuid 3f2a91c4-550e-4b7a-9d12-aabbccddee01
    [ 2] LC_VERSION_MIN_IPHONEOS      size=16  platform=iOS min=17.0.0 sdk=17.0.0
    [ 3] LC_ENCRYPTION_INFO_64        size=24  cryptoff=4096 cryptsize=12288 cryptid=0 (not encrypted)
    [ 4] LC_CODE_SIGNATURE            size=16  dataoff=16384 datasize=10800
  Summary:
    Code signature: present (offset 16384, 10800 bytes)
    Encryption:     cryptid=0 (cryptoff 4096, cryptsize 12288)
```

Error handling was exercised in the same run:

- missing file → `error: no such file: ...`, exit code 2
- non-Mach-O file → `error: bad magic 0x... (not a thin Mach-O)`, exit code 2
- no argument → usage message, exit code 1

## Research notes

- [`notes/secure-boot-chain.md`](notes/secure-boot-chain.md) — the chain of
  trust from immutable Boot ROM to kernel, Img4 manifests and personalised
  signing, and how rollback is prevented.
- [`notes/secure-enclave.md`](notes/secure-enclave.md) — SEP architecture,
  sepOS, the mailbox interface, secure storage, and why biometric data
  never reaches the Application Processor.
- [`notes/coprocessors.md`](notes/coprocessors.md) — baseband, always-on /
  sensor, wireless, and accelerator coprocessors, and the trust boundary
  each one creates.

Each note follows the same structure: architecture overview, security
properties, public research references, and open research questions.

## Sources

Apple *Apple Platform Security* guide; Apple Open Source (XNU) releases;
public headers `<mach-o/loader.h>` / `<mach/machine.h>`; the iPhone Wiki;
Mandt, Solnik & Wang, *Demystifying the Secure Enclave Processor* (Black
Hat USA 2016); Beniamini / Google Project Zero, *Over The Air: Exploiting
Broadcom's Wi-Fi Stack* (2017); Axi0mX's public checkm8 disclosure (2019).
