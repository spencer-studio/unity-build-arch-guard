# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [0.1.0] - 2026-12-15

### Added

- `archguard` command line tool.
  - PE detection: x64, ARM64, x86, 32-bit ARM, plus best-effort ARM64EC and
    ARM64X, and managed (.NET) assemblies reported as `anycpu`.
  - Mach-O detection: thin arm64 / x86_64 and universal (fat, fat64) files.
  - Targets: folders, `.app` bundles, single binaries, and zip archives read
    without extraction.
  - `--expect` with six presets, `--ignore` globs, `--strict`, `--json`,
    `--all`, `--quiet`.
  - Exit codes 0 (match), 1 (mismatch), 2 (corrupt file or unusable target).
- Unity Editor script (`Editor/BuildArchGuard.cs`, `Editor/ArchHeader.cs`):
  post-build check that fails the build on a mismatch, project-level
  settings file, and a menu to pin per-platform architectures. Not yet
  verified inside a Unity Editor.
