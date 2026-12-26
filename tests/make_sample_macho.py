#!/usr/bin/env python3
"""
make_sample_macho.py -- build a minimal, synthetic 64-bit Mach-O by hand.

The file is constructed byte-by-byte with `struct` so the test fixture has
no dependency on a macOS toolchain or on any real Apple binary. It is not
executable and contains no code -- only a header and load commands chosen to
exercise every summary path in tools/macho_inspect.py:

  * LC_SEGMENT_64 (__TEXT, with one __text section)
  * LC_UUID
  * LC_VERSION_MIN_IPHONEOS (iOS 17.0, SDK 17.0)
  * LC_ENCRYPTION_INFO_64 (cryptid 0 -- not encrypted)
  * LC_CODE_SIGNATURE (dataoff/datasize pointing past the header area)

Usage:
    python3 tests/make_sample_macho.py [output-path]
    # default output: tests/sample.macho
"""

from __future__ import annotations

import os
import struct
import sys

MH_MAGIC_64 = 0xFEEDFACF
CPU_TYPE_ARM64 = 0x0100000C
MH_EXECUTE = 2

LC_SEGMENT_64 = 0x19
LC_UUID = 0x12
LC_VERSION_MIN_IPHONEOS = 0x25
LC_ENCRYPTION_INFO_64 = 0x2C
LC_CODE_SIGNATURE = 0x1D


def version(major: int, minor: int, patch: int) -> int:
    return (major << 16) | (minor << 8) | patch


def build() -> bytes:
    # LC_SEGMENT_64 + one section_64: 72 + 80 = 152 bytes
    section = struct.pack(
        "<16s16sQQIIIIIIII",
        b"__text", b"__TEXT",
        0x100003F50,          # addr
        0x40,                 # size
        0,                    # offset (filled in below, not load-bearing here)
        2,                    # align (2^2)
        0, 0,                 # reloff, nreloc
        0x80000400,           # flags: S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS
        0, 0, 0,              # reserved1..3
    )
    segment = struct.pack(
        "<II16sQQQQiiII",
        LC_SEGMENT_64, 72 + len(section),
        b"__TEXT",
        0x100000000,          # vmaddr
        0x4000,               # vmsize
        0,                    # fileoff
        0x4000,               # filesize
        7, 5,                 # maxprot rwx, initprot r-x
        1,                    # nsects
        0,                    # flags
    ) + section

    uuid_cmd = struct.pack(
        "<II16B", LC_UUID, 24,
        0x3F, 0x2A, 0x91, 0xC4, 0x55, 0x0E, 0x4B, 0x7A,
        0x9D, 0x12, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0x01,
    )

    version_cmd = struct.pack(
        "<IIII", LC_VERSION_MIN_IPHONEOS, 16,
        version(17, 0, 0), version(17, 0, 0),
    )

    encryption_cmd = struct.pack(
        "<IIIIII", LC_ENCRYPTION_INFO_64, 24,
        0x1000,               # cryptoff
        0x3000,               # cryptsize
        0,                    # cryptid = 0 (not encrypted)
        0,                    # pad
    )

    codesig_cmd = struct.pack(
        "<IIII", LC_CODE_SIGNATURE, 16,
        0x4000,               # dataoff
        0x2A30,               # datasize
    )

    commands = segment + uuid_cmd + version_cmd + encryption_cmd + codesig_cmd

    header = struct.pack(
        "<IIIIIIII",
        MH_MAGIC_64,
        CPU_TYPE_ARM64,
        0,                    # cpusubtype
        MH_EXECUTE,
        5,                    # ncmds
        len(commands),        # sizeofcmds
        0x00200085,           # flags: MH_NOUNDEFS | MH_DYLDLINK | MH_TWOLEVEL | MH_PIE
        0,                    # reserved
    )
    return header + commands


def main(argv: list[str]) -> int:
    out = argv[1] if len(argv) > 1 else os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "sample.macho")
    data = build()
    with open(out, "wb") as fh:
        fh.write(data)
    print(f"wrote {out} ({len(data)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
