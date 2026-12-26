#!/usr/bin/env python3
"""
macho_inspect.py -- a small, dependency-free Mach-O header inspector.

Parses thin 32-bit and 64-bit Mach-O files and FAT (universal) binaries
using only the Python standard library. It reports:

  * file header (CPU type/subtype, file type, flags)
  * every load command, by name
  * segments and sections for LC_SEGMENT / LC_SEGMENT_64
  * code-signature presence and location (LC_CODE_SIGNATURE)
  * FairPlay encryption info (LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64)
  * minimum OS version (LC_VERSION_MIN_* and LC_BUILD_VERSION)

This is a read-only analysis tool for research and education. It does not
modify, decrypt, re-sign, or execute the file it inspects.

Usage:
    python3 macho_inspect.py <path-to-macho-or-fat-binary>

Exit codes: 0 = parsed, 1 = usage error, 2 = file could not be parsed.
"""

from __future__ import annotations

import struct
import sys

# --------------------------------------------------------------------------
# Constants (from <mach-o/loader.h> and <mach/machine.h>, public headers)
# --------------------------------------------------------------------------

MH_MAGIC = 0xFEEDFACE       # 32-bit, host byte order
MH_CIGAM = 0xCEFAEDFE       # 32-bit, opposite byte order
MH_MAGIC_64 = 0xFEEDFACF    # 64-bit, host byte order
MH_CIGAM_64 = 0xCFFAEDFE    # 64-bit, opposite byte order
FAT_MAGIC = 0xCAFEBABE      # universal binary, big-endian on disk
FAT_CIGAM = 0xBEBAFECA      # universal binary, little-endian on disk
FAT_MAGIC_64 = 0xCAFEBABF
FAT_CIGAM_64 = 0xBFBAFECA

LC_REQ_DYLD = 0x80000000

LOAD_COMMANDS = {
    0x00000001: "LC_SEGMENT",
    0x00000002: "LC_SYMTAB",
    0x00000003: "LC_SYMSEG",
    0x00000004: "LC_THREAD",
    0x00000005: "LC_UNIXTHREAD",
    0x00000006: "LC_LOADFVMLIB",
    0x00000007: "LC_IDFVMLIB",
    0x00000008: "LC_IDENT",
    0x00000009: "LC_FVMFILE",
    0x0000000A: "LC_PREPAGE",
    0x0000000B: "LC_DYSYMTAB",
    0x0000000C: "LC_LOAD_DYLIB",
    0x0000000D: "LC_ID_DYLIB",
    0x0000000E: "LC_LOAD_DYLINKER",
    0x0000000F: "LC_ID_DYLINKER",
    0x00000010: "LC_PREBOUND_DYLIB",
    0x00000011: "LC_ROUTINES",
    0x00000012: "LC_UUID",
    0x00000018: "LC_ROUTINES_64",
    0x00000019: "LC_SEGMENT_64",
    0x0000001D: "LC_CODE_SIGNATURE",
    0x0000001E: "LC_SEGMENT_SPLIT_INFO",
    0x00000020: "LC_LAZY_LOAD_DYLIB",
    0x00000021: "LC_ENCRYPTION_INFO",
    0x00000022: "LC_DYLD_INFO",
    0x00000024: "LC_VERSION_MIN_MACOSX",
    0x00000025: "LC_VERSION_MIN_IPHONEOS",
    0x00000026: "LC_FUNCTION_STARTS",
    0x00000027: "LC_DYLD_ENVIRONMENT",
    0x00000029: "LC_DATA_IN_CODE",
    0x0000002A: "LC_SOURCE_VERSION",
    0x0000002B: "LC_DYLIB_CODE_SIGNING_DRS",
    0x0000002C: "LC_ENCRYPTION_INFO_64",
    0x0000002D: "LC_LINKER_OPTION",
    0x0000002E: "LC_LINKER_OPTIMIZATION_HINT",
    0x0000002F: "LC_VERSION_MIN_TVOS",
    0x00000030: "LC_VERSION_MIN_WATCHOS",
    0x00000031: "LC_NOTE",
    0x00000032: "LC_BUILD_VERSION",
    LC_REQ_DYLD | 0x1C: "LC_RPATH",
    LC_REQ_DYLD | 0x1F: "LC_REEXPORT_DYLIB",
    LC_REQ_DYLD | 0x22: "LC_DYLD_INFO_ONLY",
    LC_REQ_DYLD | 0x23: "LC_LOAD_UPWARD_DYLIB",
    LC_REQ_DYLD | 0x28: "LC_MAIN",
}

CPU_TYPES = {
    7: "x86",
    0x01000007: "x86_64",
    12: "ARM",
    0x0100000C: "ARM64",
    0x0200000C: "ARM64_32",
    18: "PowerPC",
    0x01000012: "PowerPC64",
}

FILE_TYPES = {
    1: "MH_OBJECT", 2: "MH_EXECUTE", 3: "MH_FVMLIB", 4: "MH_CORE",
    5: "MH_PRELOAD", 6: "MH_DYLIB", 7: "MH_DYLINKER", 8: "MH_BUNDLE",
    9: "MH_DYLIB_STUB", 10: "MH_DSYM", 11: "MH_KEXT_BUNDLE",
}

PLATFORMS = {
    1: "macOS", 2: "iOS", 3: "tvOS", 4: "watchOS", 5: "bridgeOS",
    6: "Mac Catalyst", 7: "iOS Simulator", 8: "tvOS Simulator",
    9: "watchOS Simulator", 10: "DriverKit",
}

VERSION_MIN_COMMANDS = {
    0x24: "macOS", 0x25: "iOS", 0x2F: "tvOS", 0x30: "watchOS",
}


class MachOError(Exception):
    """Raised when a file cannot be parsed as Mach-O."""


def decode_version(value: int) -> str:
    """Mach-O versions are packed as major<<16 | minor<<8 | patch."""
    return f"{value >> 16}.{(value >> 8) & 0xFF}.{value & 0xFF}"


def cstr(raw: bytes) -> str:
    return raw.split(b"\x00", 1)[0].decode("utf-8", errors="replace")


def load_command_name(cmd: int) -> str:
    return LOAD_COMMANDS.get(cmd, f"LC_UNKNOWN_0x{cmd:08x}")


# --------------------------------------------------------------------------
# Thin Mach-O parsing
# --------------------------------------------------------------------------

def parse_thin(data: bytes, offset: int = 0, label: str = "") -> list[str]:
    """Parse one thin Mach-O image starting at `offset`. Returns report lines."""
    lines: list[str] = []
    if len(data) - offset < 4:
        raise MachOError("file too short for a Mach-O magic")

    (magic_be,) = struct.unpack_from(">I", data, offset)
    (magic_le,) = struct.unpack_from("<I", data, offset)

    if magic_le in (MH_MAGIC, MH_MAGIC_64):
        endian, magic = "<", magic_le
    elif magic_be in (MH_MAGIC, MH_MAGIC_64):
        endian, magic = ">", magic_be
    else:
        raise MachOError(
            f"bad magic 0x{magic_le:08x} at offset {offset} (not a thin Mach-O)"
        )

    is_64 = magic == MH_MAGIC_64
    header_fmt = endian + "IIIIIIII" if is_64 else endian + "IIIIIII"
    header_size = struct.calcsize(header_fmt)
    if len(data) - offset < header_size:
        raise MachOError("file truncated inside Mach-O header")

    fields = struct.unpack_from(header_fmt, data, offset)
    _, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags = fields[:7]

    prefix = f"[{label}] " if label else ""
    lines.append(f"{prefix}Mach-O {'64-bit' if is_64 else '32-bit'} "
                 f"({ 'little' if endian == '<' else 'big'}-endian)")
    lines.append(f"  CPU type:    {CPU_TYPES.get(cputype, f'unknown (0x{cputype:08x})')} "
                 f"(subtype {cpusubtype & 0xFFFFFF})")
    lines.append(f"  File type:   {FILE_TYPES.get(filetype, f'unknown ({filetype})')}")
    lines.append(f"  Load cmds:   {ncmds} ({sizeofcmds} bytes)")
    lines.append(f"  Flags:       0x{flags:08x}")
    lines.append("  Load commands:")

    cursor = offset + header_size
    code_signature = None
    encryption = None

    for index in range(ncmds):
        if len(data) - cursor < 8:
            raise MachOError(f"truncated at load command {index}")
        cmd, cmdsize = struct.unpack_from(endian + "II", data, cursor)
        name = load_command_name(cmd)
        if cmdsize < 8 or cursor + cmdsize > len(data):
            raise MachOError(
                f"load command {index} ({name}) has invalid size {cmdsize}"
            )
        body = data[cursor:cursor + cmdsize]
        detail = ""

        extra: list[str] = []
        if cmd in (0x1, 0x19):  # LC_SEGMENT / LC_SEGMENT_64
            detail = _describe_segment(body, endian, cmd == 0x19, extra)
        elif cmd == 0x12 and cmdsize >= 24:  # LC_UUID
            uuid_bytes = body[8:24]
            detail = "uuid " + "-".join([
                uuid_bytes[0:4].hex(), uuid_bytes[4:6].hex(),
                uuid_bytes[6:8].hex(), uuid_bytes[8:10].hex(),
                uuid_bytes[10:16].hex()])
        elif cmd in (0x1D,):  # LC_CODE_SIGNATURE
            dataoff, datasize = struct.unpack_from(endian + "II", body, 8)
            code_signature = (dataoff, datasize)
            detail = f"dataoff={dataoff} datasize={datasize}"
        elif cmd in (0x21, 0x2C):  # LC_ENCRYPTION_INFO(_64)
            cryptoff, cryptsize, cryptid = struct.unpack_from(endian + "III", body, 8)
            encryption = (cryptoff, cryptsize, cryptid)
            state = "encrypted regions present" if cryptid != 0 else "not encrypted"
            detail = f"cryptoff={cryptoff} cryptsize={cryptsize} cryptid={cryptid} ({state})"
        elif cmd in VERSION_MIN_COMMANDS:
            version, sdk = struct.unpack_from(endian + "II", body, 8)
            detail = (f"platform={VERSION_MIN_COMMANDS[cmd]} "
                      f"min={decode_version(version)} sdk={decode_version(sdk)}")
        elif cmd == 0x32 and cmdsize >= 24:  # LC_BUILD_VERSION
            platform, minos, sdk, _ntools = struct.unpack_from(endian + "IIII", body, 8)
            detail = (f"platform={PLATFORMS.get(platform, platform)} "
                      f"minos={decode_version(minos)} sdk={decode_version(sdk)}")
        elif cmd == (LC_REQ_DYLD | 0x28) and cmdsize >= 24:  # LC_MAIN
            entryoff, stacksize = struct.unpack_from(endian + "QQ", body, 8)
            detail = f"entryoff={entryoff} stacksize={stacksize}"

        lines.append(f"    [{index:2}] {name:<28} size={cmdsize}"
                     + (f"  {detail}" if detail else ""))
        lines.extend(extra)
        cursor += cmdsize

    lines.append("  Summary:")
    if code_signature:
        lines.append(f"    Code signature: present (offset {code_signature[0]}, "
                     f"{code_signature[1]} bytes)")
    else:
        lines.append("    Code signature: NOT present (no LC_CODE_SIGNATURE)")
    if encryption:
        lines.append(f"    Encryption:     cryptid={encryption[2]} "
                     f"(cryptoff {encryption[0]}, cryptsize {encryption[1]})")
    else:
        lines.append("    Encryption:     no LC_ENCRYPTION_INFO(_64) present")
    return lines


def _describe_segment(body: bytes, endian: str, is_64: bool, lines: list[str]) -> str:
    """Append segment/section lines to `lines`; return a one-line summary."""
    if is_64:
        if len(body) < 72:
            return "(segment command truncated)"
        segname = cstr(body[8:24])
        vmaddr, vmsize, fileoff, filesize, _maxp, _initp, nsects, _fl = \
            struct.unpack_from(endian + "QQQQiiII", body, 24)
        section_size, sect_off = 80, 72
    else:
        if len(body) < 56:
            return "(segment command truncated)"
        segname = cstr(body[8:24])
        vmaddr, vmsize, fileoff, filesize, _maxp, _initp, nsects, _fl = \
            struct.unpack_from(endian + "IIIIiiII", body, 24)
        section_size, sect_off = 68, 56

    lines.append(f"         segment {segname}: vmaddr=0x{vmaddr:x} vmsize=0x{vmsize:x} "
                 f"fileoff={fileoff} filesize={filesize} sections={nsects}")
    for s in range(nsects):
        start = sect_off + s * section_size
        if start + section_size > len(body):
            lines.append("         (section table truncated)")
            break
        sect = body[start:start + section_size]
        sectname, ssegname = cstr(sect[0:16]), cstr(sect[16:32])
        if is_64:
            addr, size = struct.unpack_from(endian + "QQ", sect, 32)
            sec_offset = struct.unpack_from(endian + "I", sect, 48)[0]
        else:
            addr, size, sec_offset = struct.unpack_from(endian + "III", sect, 32)
        lines.append(f"           section {ssegname},{sectname}: "
                     f"addr=0x{addr:x} size=0x{size:x} offset={sec_offset}")
    return f"segment {segname}"


# --------------------------------------------------------------------------
# FAT (universal) parsing
# --------------------------------------------------------------------------

def parse_fat(data: bytes) -> list[str]:
    if len(data) < 8:
        raise MachOError("file too short for a FAT header")
    (magic_be,) = struct.unpack_from(">I", data, 0)
    is_64 = magic_be in (FAT_MAGIC_64, FAT_CIGAM_64)
    endian = ">" if magic_be in (FAT_MAGIC, FAT_MAGIC_64) else "<"
    (nfat_arch,) = struct.unpack_from(endian + "I", data, 4)

    lines = [f"FAT (universal) binary: {nfat_arch} architecture(s), "
             f"{'64-bit' if is_64 else '32-bit'} arch records"]
    arch_fmt = endian + ("IIQQII" if is_64 else "IIIII")
    arch_size = struct.calcsize(arch_fmt)
    for i in range(nfat_arch):
        pos = 8 + i * arch_size
        if pos + arch_size > len(data):
            raise MachOError(f"truncated FAT arch record {i}")
        fields = struct.unpack_from(arch_fmt, data, pos)
        cputype = fields[0]
        if is_64:
            offset, size = fields[2], fields[3]
        else:
            offset, size = fields[2], fields[3]
        lines.append(f"  Arch {i}: {CPU_TYPES.get(cputype, f'cpu 0x{cputype:08x}')} "
                     f"offset={offset} size={size}")
        if offset + size > len(data):
            raise MachOError(f"arch {i} extends past end of file")
        lines.extend(parse_thin(data[offset:offset + size], 0,
                                label=f"arch {i}"))
    return lines


def inspect(path: str) -> list[str]:
    with open(path, "rb") as fh:
        data = fh.read()
    if len(data) < 4:
        raise MachOError("file is empty or too short to be a Mach-O")
    (magic_be,) = struct.unpack_from(">I", data, 0)
    if magic_be in (FAT_MAGIC, FAT_CIGAM, FAT_MAGIC_64, FAT_CIGAM_64):
        return parse_fat(data)
    return parse_thin(data)


def main(argv: list[str]) -> int:
    if len(argv) != 2:
        print(f"usage: {argv[0]} <file>", file=sys.stderr)
        return 1
    try:
        lines = inspect(argv[1])
    except FileNotFoundError:
        print(f"error: no such file: {argv[1]}", file=sys.stderr)
        return 2
    except IsADirectoryError:
        print(f"error: {argv[1]} is a directory", file=sys.stderr)
        return 2
    except MachOError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    except OSError as exc:
        print(f"error: cannot read {argv[1]}: {exc}", file=sys.stderr)
        return 2
    print("\n".join(lines))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
