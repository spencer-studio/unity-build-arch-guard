# unity-build-arch-guard

Catch wrong-architecture game builds before your players do.

`archguard` reads the headers of every binary in a build folder, a `.zip`
archive (without extracting it) or a macOS `.app` bundle and tells you which
CPU architecture each one targets. Give it an expectation and it becomes a
gate for CI or a release script: one binary with the wrong architecture and
the exit code is non-zero.

It ships with an optional Unity Editor script that runs the same check right
after every standalone build and fails the build on a mismatch.

## Why

Building Windows players on an Apple Silicon Mac can, depending on the build
settings, produce **ARM64** executables. The build succeeds, the files have the
usual names, and nothing looks wrong until someone starts the game on an
ordinary x64 PC and Windows answers *"This app can't run on your PC"*.

The reverse trap exists too: forcing the architecture to x64 to fix the
Windows build can leave the next macOS build **Intel-only**, which then runs
under translation on Apple Silicon.

Neither problem is visible from the build log or the file names. It is
visible in the first few hundred bytes of each binary, which is what this
tool reads.

## Install

Requires Python 3.9 or newer. There are no dependencies outside the standard
library.

```sh
# run straight from a clone
git clone https://github.com/spencer-studio/unity-build-arch-guard.git
cd unity-build-arch-guard
python3 -m archguard --help

# or install the `archguard` command
python3 -m pip install .
```

## Usage

```sh
# Report only: what is in this build?
archguard ./Build/MyGame

# Gate: every native binary must be x64
archguard ./Build/MyGame --expect win-x64

# Zip archives are read in place, nothing is extracted
archguard ./dist/MyGame-win.zip --expect win-x64

# macOS bundle
archguard ./Build/MyGame.app --expect mac-arm64

# Skip optional helper executables
archguard ./Build/MyGame --expect win-arm64 --ignore "UnityCrashHandler*.exe"

# Machine-readable output
archguard ./Build/MyGame --expect win-x64 --json
```

Example: an ARM64 build checked against an x64 expectation.

```text
$ archguard ./Build/MyGame --expect win-x64
STATUS    ARCH   FORMAT  PATH
MISMATCH  arm64  pe      MyGame.exe  <- expected x64, found arm64
ok        x64    pe      UnityCrashHandler64.exe
MISMATCH  arm64  pe      UnityPlayer.dll  <- expected x64, found arm64
(1 row hidden: passing managed assemblies and other-platform binaries; use --all to list them)

FAIL (expect win-x64): 2 ok, 2 mismatch
$ echo $?
1
```

In a release script:

```sh
archguard "dist/MyGame-win.zip" --expect win-x64 || { echo "wrong architecture, not uploading"; exit 1; }
```

### Options

| Option | Meaning |
| --- | --- |
| `target` | Build folder, `.app` bundle, `.zip` archive or a single binary. |
| `--expect NAME` | Architecture every binary must have (see below). Without it the tool only reports. |
| `--ignore GLOB` | Skip files matching the glob. Matched against the file name and against the path relative to the target; `*` also matches `/`. Repeatable. |
| `--strict` | Exact match only: no extra Mach-O slices, and ARM64X is not accepted as arm64. |
| `--json` | Print a JSON report instead of the table. |
| `--all` | In the table, also list passing managed assemblies and other-platform binaries. |
| `--quiet` | In the table, list only mismatched and corrupt files. |
| `--version` | Print the version. |

### Expectations

| `--expect` | A binary passes when |
| --- | --- |
| `win-x64` | PE machine is x64 (`0x8664`) |
| `win-arm64` | PE machine is ARM64 (`0xAA64`); ARM64X images also pass unless `--strict` |
| `win-x86` | PE machine is x86 (`0x14c`) |
| `mac-arm64` | Mach-O contains an `arm64` slice |
| `mac-x64` | Mach-O contains an `x86_64` slice |
| `mac-universal` | Mach-O contains both `arm64` and `x86_64` |

Notes on how files are judged:

- **Managed (.NET) assemblies** that are IL-only are reported as `anycpu` and
  pass every Windows expectation. Mono builds contain a hundred or more of
  them, so passing ones are hidden from the table by default.
- **Universal binaries** pass `mac-arm64` and `mac-x64` because they contain
  the required slice; plug-ins are often universal even in a single-arch
  build. Use `--strict` to demand an exact match.
- **Other-platform binaries** (for example a `.dll` inside a `.app`) are
  listed as `skipped` and never affect the result.
- **ARM64EC** images (x64 machine field plus hybrid metadata) are reported as
  `arm64ec` and fail both `win-x64` and `win-arm64`.
- Files are recognised by content, not by name, except that a `.exe` or
  `.dll` without a valid header counts as corrupt.
- Symbolic links are not followed.

### Exit codes

| Code | Meaning |
| --- | --- |
| `0` | Every checked binary matches (or no `--expect` was given). |
| `1` | At least one binary has the wrong architecture. |
| `2` | A binary is corrupt or unreadable, the target is missing or not a valid zip, there was nothing to check, or the command line was invalid. Takes priority over `1`. |

"Nothing to check" is an error on purpose: pointing the tool at the wrong
folder should not look like a pass.

### JSON report

```json
{
  "tool": "archguard",
  "version": "0.1.0",
  "target": "./Build/MyGame",
  "target_kind": "folder",
  "expect": "win-x64",
  "strict": false,
  "summary": {"ok": 2, "found": 0, "mismatch": 2, "corrupt": 0, "ignored": 0, "skipped": 0},
  "files": [
    {
      "path": "MyGame.exe",
      "status": "mismatch",
      "format": "pe",
      "archs": ["arm64"],
      "managed": false,
      "detail": "machine 0xaa64, PE32+",
      "reason": "expected x64, found arm64"
    }
  ],
  "error": null,
  "exit_code": 1
}
```

`status` is one of `ok`, `found` (report-only mode), `mismatch`, `corrupt`,
`ignored`, `skipped`.

## Unity Editor script

`Editor/BuildArchGuard.cs` runs the check automatically after each standalone
build (`IPostprocessBuildWithReport`) and throws `BuildFailedException` when a
native binary does not match, so the build is reported as failed in the
Editor, in batch mode and in CI.

**Install:** copy the `Editor` folder of this repository into your project as
`Assets/Editor/BuildArchGuard/`. Unity 2021.3 or newer.

**Settings** live in `ProjectSettings/BuildArchGuard.json`, created the first
time you use the menu. Commit it so the whole team shares one expectation.

```json
{
  "enabled": true,
  "windows64Expect": "x64",
  "macExpect": "arm64",
  "ignore": ["UnityCrashHandler*.exe"]
}
```

| Key | Values | Default |
| --- | --- | --- |
| `enabled` | `true`, `false` | `true` |
| `windows64Expect` | `x64`, `arm64`, `any` | `x64` |
| `macExpect` | `arm64`, `x86_64`, `universal`, `any` | `arm64` |
| `ignore` | globs (`*`, `?`) on file names or build-relative paths | none |

32-bit Windows builds are always checked against `x86`. Other build targets
are left alone.

**Menu** (`Tools > Build Arch Guard`):

- **Enabled** toggles the post-build check.
- **Pin Architectures (Windows x64, macOS arm64)** sets each platform's own
  architecture switch and saves matching expectations. The two platforms are
  pinned separately, which is the point: fixing one must not change the other.
- **Log Current Architecture Settings** prints the saved expectations and the
  Editor's current per-platform values.

The architecture switches live in optional platform modules and their types
differ between Unity versions, so the script reaches them through reflection.
If a switch does not exist in your version, the menu says so and changes
nothing; the post-build check still works.

The header parser is a separate pure class, `Editor/ArchHeader.cs`, with no
Unity dependency.

On Windows targets the script scans the whole folder that contains the
player executable, so build into a dedicated folder.

### Verification status

- The Python CLI is covered by the unit tests in `tests/` and has been run
  against real Unity player builds for Windows x64, Windows ARM64 and macOS
  arm64.
- **The Unity Editor script has not yet been run inside a Unity Editor by the
  maintainers.** It was written against the documented API, and it has not
  been compiled by Unity. Treat it as a starting point, read it before
  relying on it, and please report what you find. The CLI is the verified
  path; you can call it from your own build script in the meantime.

## Limitations

- Only headers are read. The tool does not verify that a binary is otherwise
  valid, signed or loadable.
- ARM64EC and ARM64X detection is a heuristic (machine field plus the hybrid
  metadata pointer in the load configuration) and has only been tested
  against synthetic headers.
- Managed assemblies are classified from the CLR header flags; mixed-mode
  assemblies are judged by their machine field.
- Linux ELF binaries are not inspected.
- Zip entries are decompressed into memory to be read (up to 256 MiB per
  entry). Encrypted archives and nested archives are not supported.
- The C# parser reads the first 64 KiB of each file and does not detect
  ARM64EC/ARM64X.

## Development

```sh
python3 -m unittest discover -s tests -t . -v
```

The tests build minimal PE, Mach-O and universal headers in memory; no binary
files are stored in the repository. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

---

## 한국어 요약

`archguard`는 빌드 폴더, zip 압축 파일(풀지 않고 읽음), macOS `.app` 안에 있는
실행 파일의 CPU 아키텍처를 헤더만 읽어서 확인하는 도구입니다.

- Apple Silicon Mac에서 만든 Windows 빌드가 ARM64로 나와 일반 PC에서 실행되지
  않는 문제, 반대로 macOS 빌드가 Intel 전용으로 나오는 문제를 배포 전에 잡습니다.
- `--expect win-x64`처럼 기대값을 주면 하나라도 다를 때 종료 코드 1을 돌려줍니다.
  손상된 파일이나 잘못된 경로는 종료 코드 2입니다.
- Python 3.9 이상, 표준 라이브러리만 사용합니다.
- Unity Editor 스크립트(`Editor/`)는 빌드 직후 같은 검사를 하고 맞지 않으면
  빌드를 실패 처리합니다. 다만 이 스크립트는 **아직 Unity 안에서 실행해 검증하지
  못했습니다.** 검증된 경로는 Python CLI입니다.
