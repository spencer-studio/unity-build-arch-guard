"""Builders for minimal binary headers used by the tests.

Nothing here is a real program: every blob is just enough header bytes for
the detector to read, generated on the fly so that no binaries are committed.
"""

import struct

MACHINE_X86 = 0x014C
MACHINE_X64 = 0x8664
MACHINE_ARM64 = 0xAA64
MACHINE_ARMNT = 0x01C4

CPU_X86_64 = 0x01000007
CPU_ARM64 = 0x0100000C

SECTION_RVA = 0x1000
SECTION_RAW = 0x400
CLR_RVA = 0x1000
LOADCFG_RVA = 0x1100

COMIMAGE_ILONLY = 0x1
COMIMAGE_32BITREQUIRED = 0x2


def make_pe(machine, pe32plus=True, clr_flags=None, chpe=False, e_lfanew=0x80):
    """Return bytes of a minimal PE image.

    clr_flags: if not None, add a CLR (managed) header with these flags.
    chpe:      if True, add a load config directory whose CHPEMetadataPointer
               is non-zero (the marker of ARM64EC / ARM64X images).
    """
    dos = bytearray(e_lfanew)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, e_lfanew)

    opt_size = 240 if pe32plus else 224
    coff = struct.pack("<HHIIIHH", machine, 1, 0, 0, 0, opt_size, 0x0022)

    opt = bytearray(opt_size)
    struct.pack_into("<H", opt, 0, 0x20B if pe32plus else 0x10B)
    dir_count_off = 108 if pe32plus else 92
    dirs_off = dir_count_off + 4
    struct.pack_into("<I", opt, dir_count_off, 16)
    if clr_flags is not None:
        struct.pack_into("<II", opt, dirs_off + 14 * 8, CLR_RVA, 72)
    if chpe:
        struct.pack_into("<II", opt, dirs_off + 10 * 8, LOADCFG_RVA, 0x140)

    section = bytearray(40)
    section[0:6] = b".rdata"
    struct.pack_into("<IIII", section, 8, 0x1000, SECTION_RVA, 0x400, SECTION_RAW)

    image = bytearray(dos + b"PE\0\0" + coff + opt + section)
    image.extend(b"\0" * (SECTION_RAW - len(image)))
    body = bytearray(0x400)
    if clr_flags is not None:
        struct.pack_into("<IHH", body, 0, 72, 2, 5)
        struct.pack_into("<I", body, 16, clr_flags)
    if chpe:
        off = LOADCFG_RVA - SECTION_RVA
        struct.pack_into("<I", body, off, 0x140)
        struct.pack_into("<Q", body, off + 0xC8, 0x180001234)
    image.extend(body)
    return bytes(image)


def make_macho(cputype, cpusubtype=0, big_endian=False):
    """Return bytes of a minimal thin 64-bit Mach-O header."""
    order = ">" if big_endian else "<"
    return struct.pack(order + "IiiIIIII", 0xFEEDFACF, cputype, cpusubtype,
                       2, 0, 0, 0, 0) + b"\0" * 32


def make_fat(cputypes, fat64=False):
    """Return bytes of a minimal universal (fat) Mach-O file."""
    head = struct.pack(">II", 0xCAFEBABF if fat64 else 0xCAFEBABE, len(cputypes))
    entry_size = 32 if fat64 else 20
    offset = 4096
    table = b""
    slices = b""
    for cputype in cputypes:
        thin = make_macho(cputype)
        if fat64:
            table += struct.pack(">iiQQII", cputype, 0, offset, len(thin), 12, 0)
        else:
            table += struct.pack(">iiIII", cputype, 0, offset, len(thin), 12)
        slices += thin.ljust(4096, b"\0")
        offset += 4096
    assert len(table) == entry_size * len(cputypes)
    return (head + table).ljust(4096, b"\0") + slices
