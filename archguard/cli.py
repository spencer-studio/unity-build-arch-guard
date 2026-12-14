"""Command line interface for archguard."""

import argparse
import json
import sys

from . import __version__
from .scan import (CORRUPT, EXPECTATIONS, IGNORED, MISMATCH, OK, SKIPPED, FOUND,
                   ScanError, scan_target)

EXIT_OK = 0
EXIT_MISMATCH = 1
EXIT_ERROR = 2

_LABELS = {
    OK: "ok",
    FOUND: "found",
    MISMATCH: "MISMATCH",
    CORRUPT: "CORRUPT",
    IGNORED: "ignored",
    SKIPPED: "skipped",
}


def build_parser():
    parser = argparse.ArgumentParser(
        prog="archguard",
        description="Check the CPU architecture of every binary in a build "
                    "folder, a zip archive or a macOS .app bundle.",
        epilog="Exit codes: 0 = everything matches, 1 = at least one binary "
               "has the wrong architecture, 2 = corrupt file, unreadable "
               "target, nothing to check, or bad usage.")
    parser.add_argument("target", help="build folder, .app bundle, .zip archive or single binary")
    parser.add_argument("--expect", choices=sorted(EXPECTATIONS),
                        help="architecture every binary must have; without it "
                             "the tool only reports what it finds")
    parser.add_argument("--ignore", action="append", default=[], metavar="GLOB",
                        help="skip files matching this glob (file name or "
                             "relative path); may be given several times")
    parser.add_argument("--strict", action="store_true",
                        help="require an exact match: no extra Mach-O slices, "
                             "and ARM64X is not accepted as arm64")
    parser.add_argument("--json", action="store_true", help="print a JSON report instead of a table")
    parser.add_argument("--all", action="store_true", dest="show_all",
                        help="in the table, also list passing managed (.NET) "
                             "assemblies and other-platform binaries")
    parser.add_argument("--quiet", action="store_true",
                        help="in the table, list only mismatched and corrupt files")
    parser.add_argument("--version", action="version", version="archguard " + __version__)
    return parser


def summarize(results):
    summary = {key: 0 for key in (OK, FOUND, MISMATCH, CORRUPT, IGNORED, SKIPPED)}
    for result in results:
        summary[result.status] += 1
    return summary


def decide_exit(summary, expect):
    """Return (exit_code, error_message_or_None)."""
    if summary[CORRUPT]:
        return EXIT_ERROR, None
    checked = summary[OK] + summary[MISMATCH] + summary[FOUND]
    if checked == 0:
        if expect:
            kind = "Windows (PE)" if EXPECTATIONS[expect][0] == "pe" else "macOS (Mach-O)"
            return EXIT_ERROR, "no %s binaries found to check; is this the right build?" % kind
        return EXIT_ERROR, "no PE or Mach-O binaries found"
    if summary[MISMATCH]:
        return EXIT_MISMATCH, None
    return EXIT_OK, None


def _is_routine(result):
    """Rows that are noise in a normal report: passing .NET assemblies and
    binaries of the other platform. A real build has a hundred or more."""
    return result.status == SKIPPED or (result.managed and result.status in (OK, FOUND))


def format_table(results, quiet=False, show_all=False):
    rows = []
    hidden = 0
    for result in results:
        if quiet and result.status not in (MISMATCH, CORRUPT):
            continue
        if not show_all and not quiet and _is_routine(result):
            hidden += 1
            continue
        arch = "+".join(result.archs) if result.archs else "-"
        if result.managed:
            arch += " (managed)"
        rows.append((_LABELS[result.status], arch, result.format or "-", result.path,
                     result.reason if result.status in (MISMATCH, CORRUPT) else ""))
    note = ""
    if hidden:
        note = "(%d row%s hidden: passing managed assemblies and other-platform " \
               "binaries; use --all to list them)" % (hidden, "" if hidden == 1 else "s")
    if not rows:
        return note
    header = ("STATUS", "ARCH", "FORMAT", "PATH", "")
    widths = [max(len(row[i]) for row in rows + [header]) for i in range(3)]
    lines = []
    for row in [header] + rows:
        line = "  ".join(row[i].ljust(widths[i]) for i in range(3)) + "  " + row[3]
        if row[4]:
            line += "  <- " + row[4]
        lines.append(line.rstrip())
    if note:
        lines.append(note)
    return "\n".join(lines)


def format_summary(summary, expect, exit_code):
    parts = []
    for key in (OK, FOUND, MISMATCH, CORRUPT, IGNORED, SKIPPED):
        if summary[key]:
            parts.append("%d %s" % (summary[key], key))
    verdict = {EXIT_OK: "PASS", EXIT_MISMATCH: "FAIL", EXIT_ERROR: "ERROR"}[exit_code]
    if not expect and exit_code == EXIT_OK:
        verdict = "REPORT ONLY (no --expect given)"
    else:
        verdict += " (expect %s)" % expect if expect else ""
    return "%s: %s" % (verdict, ", ".join(parts) if parts else "no binaries")


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        kind, results = scan_target(args.target, args.expect, args.strict, args.ignore)
    except ScanError as exc:
        if args.json:
            print(json.dumps({"tool": "archguard", "version": __version__,
                              "target": args.target, "expect": args.expect,
                              "error": str(exc), "exit_code": EXIT_ERROR,
                              "files": [], "summary": {}}, indent=2))
        print("archguard: error: %s" % exc, file=sys.stderr)
        return EXIT_ERROR

    summary = summarize(results)
    exit_code, error = decide_exit(summary, args.expect)

    if args.json:
        print(json.dumps({
            "tool": "archguard",
            "version": __version__,
            "target": args.target,
            "target_kind": kind,
            "expect": args.expect,
            "strict": args.strict,
            "summary": summary,
            "files": [result.to_dict() for result in results],
            "error": error,
            "exit_code": exit_code,
        }, indent=2))
    else:
        table = format_table(results, args.quiet, args.show_all)
        if table:
            print(table)
            print()
        print(format_summary(summary, args.expect, exit_code))
    if error:
        print("archguard: error: %s" % error, file=sys.stderr)
    return exit_code


if __name__ == "__main__":
    sys.exit(main())
