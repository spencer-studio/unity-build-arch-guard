import contextlib
import io
import json
import os
import tempfile
import unittest
import zipfile

from archguard.cli import main
from tests import fixtures as fx


def run_cli(*argv):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(argv))
        except SystemExit as exc:  # argparse usage errors
            code = exc.code
    return code, out.getvalue(), err.getvalue()


def write(root, relpath, data):
    path = os.path.join(root, *relpath.split("/"))
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as handle:
        handle.write(data)
    return path


class FolderTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)

    def make_windows_build(self, machine):
        write(self.root, "MyGame.exe", fx.make_pe(machine))
        write(self.root, "UnityPlayer.dll", fx.make_pe(machine))
        write(self.root, "MyGame_Data/Managed/Assembly-CSharp.dll",
              fx.make_pe(fx.MACHINE_X86, pe32plus=False, clr_flags=fx.COMIMAGE_ILONLY))
        write(self.root, "MyGame_Data/boot.config", b"wait-for-native-debugger=0\n")

    def test_matching_windows_x64_build_exits_0(self):
        self.make_windows_build(fx.MACHINE_X64)
        code, out, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 0, out)
        self.assertIn("MyGame.exe", out)
        self.assertIn("x64", out)

    def test_arm64_build_fails_x64_expectation_with_exit_1(self):
        self.make_windows_build(fx.MACHINE_ARM64)
        code, out, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 1)
        self.assertIn("MISMATCH", out)

    def test_one_stray_binary_is_enough_to_fail(self):
        self.make_windows_build(fx.MACHINE_X64)
        write(self.root, "MyGame_Data/Plugins/ARM64/native.dll", fx.make_pe(fx.MACHINE_ARM64))
        code, _, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 1)

    def test_ignore_glob_skips_optional_files(self):
        self.make_windows_build(fx.MACHINE_X64)
        write(self.root, "UnityCrashHandler32.exe", fx.make_pe(fx.MACHINE_X86, pe32plus=False))
        code, _, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 1)
        code, out, _ = run_cli(self.root, "--expect", "win-x64",
                               "--ignore", "UnityCrashHandler*.exe")
        self.assertEqual(code, 0, out)

    def test_ignore_glob_matches_relative_paths(self):
        self.make_windows_build(fx.MACHINE_X64)
        write(self.root, "MyGame_Data/Plugins/ARM64/native.dll", fx.make_pe(fx.MACHINE_ARM64))
        code, _, _ = run_cli(self.root, "--expect", "win-x64",
                             "--ignore", "MyGame_Data/Plugins/ARM64/*")
        self.assertEqual(code, 0)

    def test_table_hides_managed_and_skipped_rows_unless_all(self):
        self.make_windows_build(fx.MACHINE_X64)
        code, out, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 0)
        self.assertNotIn("Assembly-CSharp.dll", out)
        self.assertIn("1 row hidden", out)
        self.assertIn("--all", out)
        code, out, _ = run_cli(self.root, "--expect", "win-x64", "--all")
        self.assertIn("Assembly-CSharp.dll", out)
        self.assertNotIn("hidden", out)

    def test_mismatched_managed_assembly_is_never_hidden(self):
        self.make_windows_build(fx.MACHINE_X64)
        flags = fx.COMIMAGE_ILONLY | fx.COMIMAGE_32BITREQUIRED
        write(self.root, "MyGame_Data/Managed/Legacy32.dll",
              fx.make_pe(fx.MACHINE_X86, pe32plus=False, clr_flags=flags))
        code, out, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 1)
        self.assertIn("Legacy32.dll", out)

    def test_without_expect_only_reports(self):
        self.make_windows_build(fx.MACHINE_ARM64)
        code, out, _ = run_cli(self.root)
        self.assertEqual(code, 0)
        self.assertIn("arm64", out)

    def test_corrupt_exe_exits_2(self):
        self.make_windows_build(fx.MACHINE_X64)
        write(self.root, "broken.exe", b"MZ" + b"\0" * 10)
        code, out, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 2)
        self.assertIn("CORRUPT", out)

    def test_exe_extension_without_mz_is_corrupt(self):
        self.make_windows_build(fx.MACHINE_X64)
        write(self.root, "notreally.dll", b"this is not a DLL at all")
        code, _, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 2)

    def test_corruption_wins_over_mismatch(self):
        self.make_windows_build(fx.MACHINE_ARM64)
        write(self.root, "broken.exe", b"MZ")
        code, _, _ = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 2)

    def test_missing_path_exits_2(self):
        code, _, err = run_cli(os.path.join(self.root, "nope"), "--expect", "win-x64")
        self.assertEqual(code, 2)
        self.assertIn("nope", err)

    def test_no_relevant_binaries_exits_2(self):
        write(self.root, "readme.txt", b"nothing to see")
        code, _, err = run_cli(self.root, "--expect", "win-x64")
        self.assertEqual(code, 2)
        self.assertIn("no ", err.lower())

    def test_bad_expect_value_is_usage_error(self):
        code, _, _ = run_cli(self.root, "--expect", "win-sparc")
        self.assertEqual(code, 2)

    def test_single_file_target(self):
        path = write(self.root, "MyGame.exe", fx.make_pe(fx.MACHINE_ARM64))
        code, _, _ = run_cli(path, "--expect", "win-arm64")
        self.assertEqual(code, 0)

    def test_json_output(self):
        self.make_windows_build(fx.MACHINE_ARM64)
        code, out, _ = run_cli(self.root, "--expect", "win-x64", "--json")
        self.assertEqual(code, 1)
        doc = json.loads(out)
        self.assertEqual(doc["expect"], "win-x64")
        self.assertEqual(doc["exit_code"], 1)
        by_path = {entry["path"]: entry for entry in doc["files"]}
        self.assertEqual(by_path["MyGame.exe"]["status"], "mismatch")
        self.assertEqual(by_path["MyGame.exe"]["archs"], ["arm64"])
        self.assertEqual(by_path["MyGame_Data/Managed/Assembly-CSharp.dll"]["status"], "ok")
        self.assertEqual(doc["summary"]["mismatch"], 2)
        self.assertEqual(doc["summary"]["ok"], 1)

    def test_arm64x_satisfies_win_arm64_but_arm64ec_does_not(self):
        write(self.root, "a.dll", fx.make_pe(fx.MACHINE_ARM64, chpe=True))
        self.assertEqual(run_cli(self.root, "--expect", "win-arm64")[0], 0)
        write(self.root, "b.dll", fx.make_pe(fx.MACHINE_X64, chpe=True))
        self.assertEqual(run_cli(self.root, "--expect", "win-arm64")[0], 1)
        self.assertEqual(run_cli(self.root, "--expect", "win-x64")[0], 1)


class MacTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        self.app = os.path.join(self.root, "MyGame.app")

    def make_app(self, main_binary, plugin=None):
        write(self.app, "Contents/Info.plist", b"<plist></plist>")
        write(self.app, "Contents/MacOS/MyGame", main_binary)
        write(self.app, "Contents/Frameworks/UnityPlayer.dylib", main_binary)
        if plugin is not None:
            write(self.app, "Contents/PlugIns/native.bundle/Contents/MacOS/native", plugin)

    def test_arm64_app(self):
        self.make_app(fx.make_macho(fx.CPU_ARM64))
        self.assertEqual(run_cli(self.app, "--expect", "mac-arm64")[0], 0)
        self.assertEqual(run_cli(self.app, "--expect", "mac-x64")[0], 1)
        self.assertEqual(run_cli(self.app, "--expect", "mac-universal")[0], 1)

    def test_intel_only_app_fails_arm64_expectation(self):
        self.make_app(fx.make_macho(fx.CPU_X86_64))
        code, out, _ = run_cli(self.app, "--expect", "mac-arm64")
        self.assertEqual(code, 1)
        self.assertIn("x86_64", out)

    def test_universal_app(self):
        self.make_app(fx.make_fat([fx.CPU_X86_64, fx.CPU_ARM64]))
        self.assertEqual(run_cli(self.app, "--expect", "mac-universal")[0], 0)

    def test_universal_plugin_is_accepted_in_arm64_build(self):
        self.make_app(fx.make_macho(fx.CPU_ARM64),
                      plugin=fx.make_fat([fx.CPU_X86_64, fx.CPU_ARM64]))
        self.assertEqual(run_cli(self.app, "--expect", "mac-arm64")[0], 0)

    def test_strict_requires_exact_slices(self):
        self.make_app(fx.make_macho(fx.CPU_ARM64),
                      plugin=fx.make_fat([fx.CPU_X86_64, fx.CPU_ARM64]))
        self.assertEqual(run_cli(self.app, "--expect", "mac-arm64", "--strict")[0], 1)

    def test_windows_binaries_do_not_count_for_mac_expectation(self):
        self.make_app(fx.make_macho(fx.CPU_ARM64))
        write(self.app, "Contents/Resources/Data/Managed/Game.dll",
              fx.make_pe(fx.MACHINE_X86, pe32plus=False, clr_flags=fx.COMIMAGE_ILONLY))
        write(self.app, "Contents/Resources/tool.exe", fx.make_pe(fx.MACHINE_X64))
        code, out, _ = run_cli(self.app, "--expect", "mac-arm64", "--json")
        self.assertEqual(code, 0, out)
        by_path = {entry["path"]: entry for entry in json.loads(out)["files"]}
        self.assertEqual(by_path["Contents/Resources/tool.exe"]["status"], "skipped")

    def test_truncated_macho_exits_2(self):
        self.make_app(fx.make_macho(fx.CPU_ARM64))
        write(self.app, "Contents/Frameworks/bad.dylib", fx.make_macho(fx.CPU_ARM64)[:6])
        self.assertEqual(run_cli(self.app, "--expect", "mac-arm64")[0], 2)

    @unittest.skipIf(os.name == "nt", "symlinks need privileges on Windows")
    def test_symlinks_are_not_followed(self):
        self.make_app(fx.make_macho(fx.CPU_ARM64))
        outside = write(self.root, "outside/intel", fx.make_macho(fx.CPU_X86_64))
        os.symlink(outside, os.path.join(self.app, "Contents", "MacOS", "link"))
        os.symlink(os.path.dirname(outside), os.path.join(self.app, "Contents", "dirlink"))
        self.assertEqual(run_cli(self.app, "--expect", "mac-arm64")[0], 0)


class ZipTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = self._tmp.name
        self.addCleanup(self._tmp.cleanup)
        self.zip_path = os.path.join(self.root, "MyGame-win.zip")

    def make_zip(self, machine, extra=None):
        with zipfile.ZipFile(self.zip_path, "w", zipfile.ZIP_DEFLATED) as archive:
            archive.writestr("MyGame/MyGame.exe", fx.make_pe(machine))
            archive.writestr("MyGame/UnityPlayer.dll", fx.make_pe(machine))
            archive.writestr("MyGame/MyGame_Data/level0", b"\0" * 2048)
            for name, data in (extra or {}).items():
                archive.writestr(name, data)

    def test_zip_is_read_without_extracting(self):
        self.make_zip(fx.MACHINE_X64)
        before = sorted(os.listdir(self.root))
        code, out, _ = run_cli(self.zip_path, "--expect", "win-x64")
        self.assertEqual(code, 0, out)
        self.assertIn("MyGame/MyGame.exe", out)
        self.assertEqual(sorted(os.listdir(self.root)), before)

    def test_zip_mismatch(self):
        self.make_zip(fx.MACHINE_ARM64)
        self.assertEqual(run_cli(self.zip_path, "--expect", "win-x64")[0], 1)
        self.assertEqual(run_cli(self.zip_path, "--expect", "win-arm64")[0], 0)

    def test_zip_ignore(self):
        self.make_zip(fx.MACHINE_X64, extra={
            "MyGame/UnityCrashHandler32.exe": fx.make_pe(fx.MACHINE_X86, pe32plus=False)})
        self.assertEqual(run_cli(self.zip_path, "--expect", "win-x64")[0], 1)
        self.assertEqual(run_cli(self.zip_path, "--expect", "win-x64",
                                 "--ignore", "UnityCrashHandler*")[0], 0)

    def test_zip_with_mac_app(self):
        with zipfile.ZipFile(self.zip_path, "w") as archive:
            archive.writestr("MyGame.app/Contents/MacOS/MyGame", fx.make_macho(fx.CPU_ARM64))
        self.assertEqual(run_cli(self.zip_path, "--expect", "mac-arm64")[0], 0)

    def test_corrupt_zip_exits_2(self):
        with open(self.zip_path, "wb") as handle:
            handle.write(b"PK\x03\x04 this is not a real archive")
        code, _, err = run_cli(self.zip_path, "--expect", "win-x64")
        self.assertEqual(code, 2)
        self.assertTrue(err.strip())

    def test_corrupt_entry_inside_zip_exits_2(self):
        self.make_zip(fx.MACHINE_X64, extra={"MyGame/broken.dll": b"MZ\0\0"})
        self.assertEqual(run_cli(self.zip_path, "--expect", "win-x64")[0], 2)


if __name__ == "__main__":
    unittest.main()
