"""Walk a build (folder, zip archive or single file) and judge every binary."""

import fnmatch
import os
import zipfile
import zlib

from .detect import CorruptBinaryError, detect, detect_bytes

# expectation name -> (binary family, architectures that must be present)
EXPECTATIONS = {
    "win-x64": ("pe", ("x64",)),
    "win-arm64": ("pe", ("arm64",)),
    "win-x86": ("pe", ("x86",)),
    "mac-arm64": ("macho", ("arm64",)),
    "mac-x64": ("macho", ("x86_64",)),
    "mac-universal": ("macho", ("arm64", "x86_64")),
}

PE_EXTENSIONS = (".exe", ".dll")

# Zip entries are decompressed into memory; anything larger than this is only
# read up to the limit, which still covers every header the detector needs.
ZIP_READ_LIMIT = 256 * 1024 * 1024

OK, MISMATCH, IGNORED, CORRUPT, SKIPPED, FOUND = (
    "ok", "mismatch", "ignored", "corrupt", "skipped", "found")


class ScanError(Exception):
    """The target itself cannot be scanned (missing, unreadable, not a zip...)."""


class FileResult(object):
    def __init__(self, path, status, info=None, reason=""):
        self.path = path
        self.status = status
        self.format = info.format if info else None
        self.archs = list(info.archs) if info else []
        self.managed = bool(info.managed) if info else False
        self.detail = info.detail if info else ""
        self.reason = reason

    def to_dict(self):
        return {
            "path": self.path,
            "status": self.status,
            "format": self.format,
            "archs": self.archs,
            "managed": self.managed,
            "detail": self.detail,
            "reason": self.reason,
        }


def family(binary_format):
    return "macho" if binary_format in ("macho", "macho-fat") else binary_format


def judge(info, expect, strict=False):
    """Return (status, reason) for one detected binary against an expectation."""
    if expect is None:
        return FOUND, ""
    wanted_family, wanted = EXPECTATIONS[expect]
    if family(info.format) != wanted_family:
        return SKIPPED, "not a %s binary" % ("Windows" if wanted_family == "pe" else "macOS")
    have = set(info.archs)
    if wanted_family == "pe":
        arch = info.archs[0]
        if arch == wanted[0] or arch == "anycpu":
            return OK, ""
        if arch == "arm64x" and wanted[0] == "arm64" and not strict:
            return OK, "ARM64X image, loadable by ARM64 processes"
        return MISMATCH, "expected %s, found %s" % (wanted[0], arch)
    missing = [name for name in wanted if name not in have]
    if missing:
        return MISMATCH, "expected %s, found %s" % ("+".join(wanted), "+".join(info.archs))
    if strict and have != set(wanted):
        return MISMATCH, "strict: expected exactly %s, found %s" % (
            "+".join(wanted), "+".join(info.archs))
    return OK, ""


def is_ignored(path, patterns):
    """True when a relative path (forward slashes) matches any ignore glob.

    A pattern matches against the whole relative path, against the file name
    alone, or against any trailing part of the path.
    """
    name = path.rsplit("/", 1)[-1]
    for pattern in patterns:
        if (fnmatch.fnmatchcase(path, pattern)
                or fnmatch.fnmatchcase(name, pattern)
                or fnmatch.fnmatchcase(path, "*/" + pattern)):
            return True
    return False


def _classify(path, read_at, expect, strict, ignore):
    """Return a FileResult, or None when the entry is not a binary at all."""
    try:
        info = detect(read_at)
    except CorruptBinaryError as exc:
        if is_ignored(path, ignore):
            return FileResult(path, IGNORED, reason="matched --ignore")
        if path.lower().endswith(PE_EXTENSIONS) or not _starts_with_mz(read_at):
            return FileResult(path, CORRUPT, reason=str(exc))
        return None  # a data file that merely happens to start with "MZ"
    if info is None:
        if path.lower().endswith(PE_EXTENSIONS):
            if is_ignored(path, ignore):
                return FileResult(path, IGNORED, reason="matched --ignore")
            return FileResult(path, CORRUPT, reason="no MZ header in a %s file"
                              % os.path.splitext(path)[1].lower())
        return None
    if is_ignored(path, ignore):
        return FileResult(path, IGNORED, info, "matched --ignore")
    status, reason = judge(info, expect, strict)
    return FileResult(path, status, info, reason)


def _starts_with_mz(read_at):
    return read_at(0, 2) == b"MZ"


def _file_reader(handle):
    def read_at(offset, size):
        handle.seek(offset)
        return handle.read(size)
    return read_at


def _scan_disk_file(full_path, rel_path, expect, strict, ignore):
    try:
        with open(full_path, "rb") as handle:
            return _classify(rel_path, _file_reader(handle), expect, strict, ignore)
    except OSError as exc:
        return FileResult(rel_path, CORRUPT, reason="unreadable: %s" % exc.strerror)


def scan_folder(root, expect=None, strict=False, ignore=()):
    results = []
    for current, dirs, files in os.walk(root, followlinks=False):
        dirs.sort()
        for name in sorted(files):
            full_path = os.path.join(current, name)
            if os.path.islink(full_path) or not os.path.isfile(full_path):
                continue
            rel_path = os.path.relpath(full_path, root).replace(os.sep, "/")
            result = _scan_disk_file(full_path, rel_path, expect, strict, ignore)
            if result is not None:
                results.append(result)
    return results


def scan_zip(zip_path, expect=None, strict=False, ignore=()):
    results = []
    try:
        archive = zipfile.ZipFile(zip_path)
    except (zipfile.BadZipFile, OSError) as exc:
        raise ScanError("cannot read zip archive %s: %s" % (zip_path, exc))
    with archive:
        for entry in archive.infolist():
            name = entry.filename
            if name.endswith("/"):
                continue
            is_pe_name = name.lower().endswith(PE_EXTENSIONS)
            try:
                with archive.open(entry) as stream:
                    head = stream.read(4096)
                    if is_pe_name or head[:2] == b"MZ":
                        head += stream.read(ZIP_READ_LIMIT - len(head))
            except (zipfile.BadZipFile, zlib.error, EOFError, RuntimeError,
                    NotImplementedError, OSError) as exc:
                if is_ignored(name, ignore):
                    results.append(FileResult(name, IGNORED, reason="matched --ignore"))
                else:
                    results.append(FileResult(name, CORRUPT,
                                              reason="cannot read zip entry: %s" % exc))
                continue
            data = head
            result = _classify(
                name, lambda offset, size, data=data: data[offset:offset + size],
                expect, strict, ignore)
            if result is not None:
                results.append(result)
    return results


def scan_target(target, expect=None, strict=False, ignore=()):
    """Scan a folder, a zip archive or a single binary.

    Returns (kind, results) where kind is "folder", "zip" or "file".
    Raises ScanError when the target cannot be scanned at all.
    """
    if not os.path.exists(target):
        raise ScanError("path does not exist: %s" % target)
    if os.path.isdir(target):
        return "folder", scan_folder(target, expect, strict, ignore)
    if target.lower().endswith(".zip") or zipfile.is_zipfile(target):
        return "zip", scan_zip(target, expect, strict, ignore)
    result = _scan_disk_file(target, os.path.basename(target), expect, strict, ())
    if result is None:
        raise ScanError("not a PE or Mach-O binary: %s" % target)
    return "file", [result]


__all__ = [
    "EXPECTATIONS", "FileResult", "ScanError", "detect_bytes", "is_ignored",
    "judge", "scan_folder", "scan_target", "scan_zip",
]
