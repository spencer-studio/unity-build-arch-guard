import unittest

from archguard.detect import CorruptBinaryError, detect_bytes
from tests import fixtures as fx


class PeDetectionTests(unittest.TestCase):
    def test_x64(self):
        info = detect_bytes(fx.make_pe(fx.MACHINE_X64))
        self.assertEqual(info.format, "pe")
        self.assertEqual(info.archs, ("x64",))
        self.assertFalse(info.managed)

    def test_arm64(self):
        self.assertEqual(detect_bytes(fx.make_pe(fx.MACHINE_ARM64)).archs, ("arm64",))

    def test_x86(self):
        info = detect_bytes(fx.make_pe(fx.MACHINE_X86, pe32plus=False))
        self.assertEqual(info.archs, ("x86",))

    def test_armnt(self):
        info = detect_bytes(fx.make_pe(fx.MACHINE_ARMNT, pe32plus=False))
        self.assertEqual(info.archs, ("arm",))

    def test_unknown_machine_is_reported_as_hex(self):
        info = detect_bytes(fx.make_pe(0x1234))
        self.assertEqual(info.archs, ("unknown-0x1234",))

    def test_arm64ec_is_x64_machine_with_chpe_metadata(self):
        info = detect_bytes(fx.make_pe(fx.MACHINE_X64, chpe=True))
        self.assertEqual(info.archs, ("arm64ec",))

    def test_arm64x_is_arm64_machine_with_chpe_metadata(self):
        info = detect_bytes(fx.make_pe(fx.MACHINE_ARM64, chpe=True))
        self.assertEqual(info.archs, ("arm64x",))

    def test_managed_il_only_is_anycpu(self):
        blob = fx.make_pe(fx.MACHINE_X86, pe32plus=False, clr_flags=fx.COMIMAGE_ILONLY)
        info = detect_bytes(blob)
        self.assertTrue(info.managed)
        self.assertEqual(info.archs, ("anycpu",))

    def test_managed_32bit_required_is_x86(self):
        flags = fx.COMIMAGE_ILONLY | fx.COMIMAGE_32BITREQUIRED
        info = detect_bytes(fx.make_pe(fx.MACHINE_X86, pe32plus=False, clr_flags=flags))
        self.assertTrue(info.managed)
        self.assertEqual(info.archs, ("x86",))

    def test_managed_x64_keeps_machine(self):
        info = detect_bytes(fx.make_pe(fx.MACHINE_X64, clr_flags=fx.COMIMAGE_ILONLY))
        self.assertTrue(info.managed)
        self.assertEqual(info.archs, ("x64",))

    def test_large_e_lfanew(self):
        info = detect_bytes(fx.make_pe(fx.MACHINE_X64, e_lfanew=0x200))
        self.assertEqual(info.archs, ("x64",))


class PeCorruptionTests(unittest.TestCase):
    def test_truncated_after_dos_header(self):
        with self.assertRaises(CorruptBinaryError):
            detect_bytes(fx.make_pe(fx.MACHINE_X64)[:0x50])

    def test_bad_pe_signature(self):
        blob = bytearray(fx.make_pe(fx.MACHINE_X64))
        blob[0x80:0x84] = b"XX\0\0"
        with self.assertRaises(CorruptBinaryError):
            detect_bytes(bytes(blob))

    def test_e_lfanew_points_outside_file(self):
        blob = bytearray(fx.make_pe(fx.MACHINE_X64))
        blob[0x3C:0x40] = (0x7FFFFFF0).to_bytes(4, "little")
        with self.assertRaises(CorruptBinaryError):
            detect_bytes(bytes(blob))

    def test_mz_only_two_bytes(self):
        with self.assertRaises(CorruptBinaryError):
            detect_bytes(b"MZ")


class MachODetectionTests(unittest.TestCase):
    def test_thin_arm64(self):
        info = detect_bytes(fx.make_macho(fx.CPU_ARM64))
        self.assertEqual(info.format, "macho")
        self.assertEqual(info.archs, ("arm64",))

    def test_thin_arm64e_counts_as_arm64(self):
        info = detect_bytes(fx.make_macho(fx.CPU_ARM64, cpusubtype=2))
        self.assertEqual(info.archs, ("arm64",))

    def test_thin_x86_64(self):
        self.assertEqual(detect_bytes(fx.make_macho(fx.CPU_X86_64)).archs, ("x86_64",))

    def test_big_endian_header(self):
        info = detect_bytes(fx.make_macho(fx.CPU_X86_64, big_endian=True))
        self.assertEqual(info.archs, ("x86_64",))

    def test_fat_universal(self):
        info = detect_bytes(fx.make_fat([fx.CPU_X86_64, fx.CPU_ARM64]))
        self.assertEqual(info.format, "macho-fat")
        self.assertEqual(info.archs, ("arm64", "x86_64"))

    def test_fat64(self):
        info = detect_bytes(fx.make_fat([fx.CPU_ARM64], fat64=True))
        self.assertEqual(info.format, "macho-fat")
        self.assertEqual(info.archs, ("arm64",))

    def test_truncated_thin_header(self):
        with self.assertRaises(CorruptBinaryError):
            detect_bytes(fx.make_macho(fx.CPU_ARM64)[:6])

    def test_truncated_fat_table(self):
        with self.assertRaises(CorruptBinaryError):
            detect_bytes(fx.make_fat([fx.CPU_X86_64, fx.CPU_ARM64])[:20])


class NonBinaryTests(unittest.TestCase):
    def test_text_is_not_a_binary(self):
        self.assertIsNone(detect_bytes(b"hello world, just text"))

    def test_empty_is_not_a_binary(self):
        self.assertIsNone(detect_bytes(b""))

    def test_java_class_file_is_not_fat_macho(self):
        # Java class files share the 0xCAFEBABE magic; the next field is the
        # class file version (e.g. 52 for Java 8), far above any slice count.
        blob = b"\xca\xfe\xba\xbe" + (52).to_bytes(4, "big") + b"\0" * 64
        self.assertIsNone(detect_bytes(blob))


if __name__ == "__main__":
    unittest.main()
