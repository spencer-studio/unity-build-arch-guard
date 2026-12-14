"""Pure header detection for PE (Windows) and Mach-O (macOS) binaries.

Nothing in this module touches the file system. Callers hand in either a
bytes object (``detect_bytes``) or a ``read_at(offset, size)`` callable
(``detect``), which keeps the logic easy to test and lets the scanner read
only the few kilobytes it needs from large files.
"""

import struct
from collections import namedtuple

BinaryInfo = namedtuple("BinaryInfo", "format archs managed detail")
BinaryInfo.__doc__ = """Result of a successful detection.

format:  "pe", "macho" or "macho-fat"
archs:   tuple of architecture names, sorted; one entry except for fat files
managed: True for .NET assemblies (PE files with a CLR header)
detail:  short human-readable note, e.g. "machine 0x8664, PE32+"
"""


class CorruptBinaryError(ValueError):
    """The data starts like a known binary but its headers cannot be read."""


PE_MACHINES = {
    0x014C: "x86",
    0x8664: "x64",
    0xAA64: "arm64",
    0x01C0: "arm",    # ARM little endian
    0x01C2: "arm",    # Thumb
    0x01C4: "arm",    # ARMNT (Thumb-2), 32-bit Windows on ARM
    0xA641: "arm64ec",
    0xA64E: "arm64x",
    0x0200: "ia64",
}

MACHO_CPUS = {
    0x00000007: "i386",
    0x01000007: "x86_64",
    0x0000000C: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    0x00000012: "ppc",
    0x01000012: "ppc64",
}

_MACHO_THIN = {
    b"\xcf\xfa\xed\xfe": "<",  # 64-bit, little endian
    b"\xce\xfa\xed\xfe": "<",  # 32-bit, little endian
    b"\xfe\xed\xfa\xcf": ">",  # 64-bit, big endian
    b"\xfe\xed\xfa\xce": ">",  # 32-bit, big endian
}
_FAT_MAGIC = b"\xca\xfe\xba\xbe"
_FAT_MAGIC_64 = b"\xca\xfe\xba\xbf"

# Java class files also start with 0xCAFEBABE; their next 32-bit field is the
# class file version (>= 45), while real fat files hold a handful of slices.
_MAX_FAT_SLICES = 30

_DIR_LOAD_CONFIG = 10
_DIR_CLR = 14
_COMIMAGE_ILONLY = 0x00001
_COMIMAGE_32BITREQUIRED = 0x00002
_COMIMAGE_32BITPREFERRED = 0x20000
_CHPE_POINTER_OFFSET_64 = 0xC8  # IMAGE_LOAD_CONFIG_DIRECTORY64.CHPEMetadataPointer


def detect_bytes(data):
    """Detect the binary type of an in-memory blob. See ``detect``."""
    view = bytes(data)
    return detect(lambda offset, size: view[offset:offset + size])


def detect(read_at):
    """Detect what kind of binary ``read_at`` exposes.

    ``read_at(offset, size)`` must return up to ``size`` bytes starting at
    ``offset`` (fewer at end of data, like a file read).

    Returns a ``BinaryInfo``, or ``None`` when the data is not a PE or Mach-O
    file at all. Raises ``CorruptBinaryError`` when it starts like one but the
    headers are truncated or inconsistent.
    """
    magic = read_at(0, 4)
    if magic[:2] == b"MZ":
        return _detect_pe(read_at)
    if magic in _MACHO_THIN:
        return _detect_macho_thin(read_at, _MACHO_THIN[magic])
    if magic in (_FAT_MAGIC, _FAT_MAGIC_64):
        return _detect_macho_fat(read_at, fat64=(magic == _FAT_MAGIC_64))
    return None


def _need(read_at, offset, size, what):
    blob = read_at(offset, size)
    if len(blob) < size:
        raise CorruptBinaryError("truncated %s" % what)
    return blob


def _detect_pe(read_at):
    dos = _need(read_at, 0, 0x40, "DOS header")
    (e_lfanew,) = struct.unpack_from("<I", dos, 0x3C)
    if e_lfanew < 0x40:
        raise CorruptBinaryError("PE header offset 0x%x is inside the DOS header" % e_lfanew)
    signature = read_at(e_lfanew, 4)
    if signature != b"PE\0\0":
        raise CorruptBinaryError("missing PE signature at offset 0x%x" % e_lfanew)
    coff = _need(read_at, e_lfanew + 4, 20, "COFF header")
    machine, section_count, _, _, _, opt_size, _ = struct.unpack("<HHIIIHH", coff)

    arch = PE_MACHINES.get(machine, "unknown-0x%04x" % machine)
    detail = "machine 0x%04x" % machine
    managed = False

    opt_offset = e_lfanew + 24
    optional = read_at(opt_offset, opt_size)
    directories, pe32plus = _pe_directories(optional)
    if pe32plus is not None:
        detail += ", PE32+" if pe32plus else ", PE32"
    sections = _pe_sections(read_at, opt_offset + opt_size, section_count)

    clr_flags = _pe_clr_flags(read_at, directories, sections)
    if clr_flags is not None:
        managed = True
        il_only = bool(clr_flags & _COMIMAGE_ILONLY)
        required32 = bool(clr_flags & _COMIMAGE_32BITREQUIRED)
        preferred32 = bool(clr_flags & _COMIMAGE_32BITPREFERRED)
        if machine == 0x014C and il_only and (preferred32 or not required32):
            arch = "anycpu"
        detail += ", managed (CLR flags 0x%x)" % clr_flags
    elif pe32plus and _pe_has_chpe(read_at, directories, sections):
        if machine == 0x8664:
            arch = "arm64ec"
            detail += ", CHPE metadata present"
        elif machine == 0xAA64:
            arch = "arm64x"
            detail += ", CHPE metadata present"

    return BinaryInfo("pe", (arch,), managed, detail)


def _pe_directories(optional):
    """Return ({index: (rva, size)}, is_pe32plus) from optional header bytes."""
    if len(optional) < 2:
        return {}, None
    (magic,) = struct.unpack_from("<H", optional, 0)
    if magic == 0x20B:
        pe32plus, count_offset = True, 108
    elif magic == 0x10B:
        pe32plus, count_offset = False, 92
    else:
        return {}, None
    if len(optional) < count_offset + 4:
        return {}, pe32plus
    (count,) = struct.unpack_from("<I", optional, count_offset)
    directories = {}
    for index in range(min(count, 16)):
        offset = count_offset + 4 + index * 8
        if len(optional) < offset + 8:
            break
        directories[index] = struct.unpack_from("<II", optional, offset)
    return directories, pe32plus


def _pe_sections(read_at, offset, count):
    """Return a list of (virtual_address, span, raw_pointer) tuples."""
    sections = []
    table = read_at(offset, min(count, 96) * 40)
    for index in range(len(table) // 40):
        virtual_size, virtual_address, raw_size, raw_pointer = struct.unpack_from(
            "<IIII", table, index * 40 + 8)
        sections.append((virtual_address, max(virtual_size, raw_size), raw_pointer))
    return sections


def _rva_to_offset(rva, sections):
    for virtual_address, span, raw_pointer in sections:
        if virtual_address <= rva < virtual_address + span:
            return rva - virtual_address + raw_pointer
    return None


def _pe_clr_flags(read_at, directories, sections):
    """Return the CLR header flags, or None when the image is not managed."""
    rva, size = directories.get(_DIR_CLR, (0, 0))
    if not rva or not size:
        return None
    offset = _rva_to_offset(rva, sections)
    header = read_at(offset, 20) if offset is not None else b""
    if len(header) < 20:
        return 0  # managed, but flags unreadable: report the COFF machine
    return struct.unpack_from("<I", header, 16)[0]


def _pe_has_chpe(read_at, directories, sections):
    """True when a 64-bit image carries hybrid (ARM64EC/ARM64X) metadata."""
    rva, size = directories.get(_DIR_LOAD_CONFIG, (0, 0))
    if not rva or not size:
        return False
    offset = _rva_to_offset(rva, sections)
    if offset is None:
        return False
    head = read_at(offset, 4)
    if len(head) < 4:
        return False
    (declared,) = struct.unpack("<I", head)
    if declared < _CHPE_POINTER_OFFSET_64 + 8:
        return False
    pointer = read_at(offset + _CHPE_POINTER_OFFSET_64, 8)
    return len(pointer) == 8 and struct.unpack("<Q", pointer)[0] != 0


def _macho_cpu_name(cputype):
    cputype &= 0xFFFFFFFF
    return MACHO_CPUS.get(cputype, "unknown-0x%08x" % cputype)


def _detect_macho_thin(read_at, order):
    header = _need(read_at, 0, 16, "Mach-O header")
    _, cputype, cpusubtype, _ = struct.unpack(order + "IiiI", header)
    name = _macho_cpu_name(cputype)
    detail = "cputype 0x%08x" % (cputype & 0xFFFFFFFF)
    if name == "arm64" and (cpusubtype & 0x00FFFFFF) == 2:
        detail += ", arm64e"
    return BinaryInfo("macho", (name,), False, detail)


def _detect_macho_fat(read_at, fat64):
    header = _need(read_at, 0, 8, "fat header")
    (count,) = struct.unpack_from(">I", header, 4)
    if count == 0 or count > _MAX_FAT_SLICES:
        return None  # e.g. a Java class file, which shares the magic number
    entry_size = 32 if fat64 else 20
    table = _need(read_at, 8, count * entry_size, "fat architecture table")
    names = set()
    for index in range(count):
        (cputype,) = struct.unpack_from(">i", table, index * entry_size)
        names.add(_macho_cpu_name(cputype))
    detail = "%d slice%s" % (count, "" if count == 1 else "s")
    return BinaryInfo("macho-fat", tuple(sorted(names)), False, detail)
