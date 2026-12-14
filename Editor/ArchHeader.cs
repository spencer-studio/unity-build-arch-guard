// Pure header detection for PE (Windows) and Mach-O (macOS) binaries.
//
// This file has no UnityEditor or UnityEngine dependency on purpose: the
// logic is a pure function over a byte array, so it can be unit tested or
// reused outside the Editor. It mirrors archguard/detect.py, minus the
// deeper checks (ARM64EC/ARM64X and CLR flags) that need more than the
// leading bytes of the file.

using System;
using System.Collections.Generic;

namespace SpencerStudio.BuildArchGuard
{
    public enum BinaryKind
    {
        /// <summary>Not a PE or Mach-O file.</summary>
        None,
        /// <summary>Windows PE image (.exe / .dll).</summary>
        Pe,
        /// <summary>macOS Mach-O image, thin or universal.</summary>
        MachO,
        /// <summary>Starts like a binary but the headers cannot be read.</summary>
        Corrupt,
    }

    public struct BinaryInfo
    {
        public BinaryKind Kind;
        /// <summary>Architecture names: x64, arm64, x86, arm for PE; arm64, x86_64, i386... for Mach-O.</summary>
        public string[] Archs;
        /// <summary>True for .NET assemblies (PE images with a CLR header).</summary>
        public bool Managed;
        /// <summary>Human-readable note, or the reason when Kind is Corrupt.</summary>
        public string Detail;

        public bool HasArch(string arch)
        {
            if (Archs == null) return false;
            for (int i = 0; i < Archs.Length; i++)
            {
                if (Archs[i] == arch) return true;
            }
            return false;
        }

        public string ArchText
        {
            get { return Archs == null || Archs.Length == 0 ? "-" : string.Join("+", Archs); }
        }
    }

    public static class ArchHeader
    {
        /// <summary>How many leading bytes callers should pass to Detect.</summary>
        public const int RecommendedHeadSize = 64 * 1024;

        const int MaxFatSlices = 30;
        const int ClrDirectoryIndex = 14;

        /// <summary>
        /// Classify a file from its leading bytes. Never throws; unreadable
        /// headers are reported as BinaryKind.Corrupt.
        /// </summary>
        public static BinaryInfo Detect(byte[] head)
        {
            if (head == null || head.Length < 4)
            {
                if (head != null && head.Length >= 2 && head[0] == (byte)'M' && head[1] == (byte)'Z')
                {
                    return Corrupt("truncated DOS header");
                }
                return NoBinary();
            }

            if (head[0] == (byte)'M' && head[1] == (byte)'Z')
            {
                return DetectPe(head);
            }

            uint magicBe = ReadU32(head, 0, true);
            switch (magicBe)
            {
                case 0xFEEDFACFu:
                case 0xFEEDFACEu:
                    return DetectThin(head, true);
                case 0xCFFAEDFEu:
                case 0xCEFAEDFEu:
                    return DetectThin(head, false);
                case 0xCAFEBABEu:
                    return DetectFat(head, false);
                case 0xCAFEBABFu:
                    return DetectFat(head, true);
                default:
                    return NoBinary();
            }
        }

        public static string PeMachineName(ushort machine)
        {
            switch (machine)
            {
                case 0x014C: return "x86";
                case 0x8664: return "x64";
                case 0xAA64: return "arm64";
                case 0x01C0:
                case 0x01C2:
                case 0x01C4: return "arm";
                case 0xA641: return "arm64ec";
                case 0xA64E: return "arm64x";
                default: return "unknown-0x" + machine.ToString("x4");
            }
        }

        public static string MachCpuName(uint cpuType)
        {
            switch (cpuType)
            {
                case 0x00000007u: return "i386";
                case 0x01000007u: return "x86_64";
                case 0x0000000Cu: return "arm";
                case 0x0100000Cu: return "arm64";
                case 0x0200000Cu: return "arm64_32";
                default: return "unknown-0x" + cpuType.ToString("x8");
            }
        }

        static BinaryInfo DetectPe(byte[] head)
        {
            if (head.Length < 0x40) return Corrupt("truncated DOS header");
            uint lfanew = ReadU32(head, 0x3C, false);
            if (lfanew < 0x40) return Corrupt("PE header offset is inside the DOS header");
            if ((long)lfanew + 24 > head.Length) return Corrupt("PE header lies outside the bytes read");
            int pe = (int)lfanew;
            if (head[pe] != (byte)'P' || head[pe + 1] != (byte)'E' || head[pe + 2] != 0 || head[pe + 3] != 0)
            {
                return Corrupt("missing PE signature");
            }

            ushort machine = ReadU16(head, pe + 4);
            ushort optionalSize = ReadU16(head, pe + 20);
            int optional = pe + 24;

            BinaryInfo info = new BinaryInfo();
            info.Kind = BinaryKind.Pe;
            info.Archs = new[] { PeMachineName(machine) };
            info.Detail = "machine 0x" + machine.ToString("x4");
            info.Managed = HasClrDirectory(head, optional, optionalSize);
            return info;
        }

        static bool HasClrDirectory(byte[] head, int optional, int optionalSize)
        {
            if (optionalSize < 2 || optional + 2 > head.Length) return false;
            ushort magic = ReadU16(head, optional);
            int countOffset;
            if (magic == 0x20B) countOffset = 108;
            else if (magic == 0x10B) countOffset = 92;
            else return false;

            int entry = optional + countOffset + 4 + ClrDirectoryIndex * 8;
            if (countOffset + 4 + (ClrDirectoryIndex + 1) * 8 > optionalSize) return false;
            if (entry + 8 > head.Length) return false;
            uint count = ReadU32(head, optional + countOffset, false);
            if (count <= ClrDirectoryIndex) return false;
            uint rva = ReadU32(head, entry, false);
            uint size = ReadU32(head, entry + 4, false);
            return rva != 0 && size != 0;
        }

        static BinaryInfo DetectThin(byte[] head, bool bigEndian)
        {
            if (head.Length < 16) return Corrupt("truncated Mach-O header");
            uint cpuType = ReadU32(head, 4, bigEndian);
            BinaryInfo info = new BinaryInfo();
            info.Kind = BinaryKind.MachO;
            info.Archs = new[] { MachCpuName(cpuType) };
            info.Detail = "cputype 0x" + cpuType.ToString("x8");
            return info;
        }

        static BinaryInfo DetectFat(byte[] head, bool fat64)
        {
            if (head.Length < 8) return Corrupt("truncated fat header");
            uint count = ReadU32(head, 4, true);
            // Java class files share the 0xCAFEBABE magic; their "count" is a
            // class file version of 45 or more.
            if (count == 0 || count > MaxFatSlices) return NoBinary();

            int entrySize = fat64 ? 32 : 20;
            if (8 + (long)count * entrySize > head.Length) return Corrupt("truncated fat architecture table");

            List<string> names = new List<string>();
            for (int i = 0; i < count; i++)
            {
                string name = MachCpuName(ReadU32(head, 8 + i * entrySize, true));
                if (!names.Contains(name)) names.Add(name);
            }
            names.Sort(StringComparer.Ordinal);

            BinaryInfo info = new BinaryInfo();
            info.Kind = BinaryKind.MachO;
            info.Archs = names.ToArray();
            info.Detail = count + " slice(s)";
            return info;
        }

        static BinaryInfo NoBinary()
        {
            BinaryInfo info = new BinaryInfo();
            info.Kind = BinaryKind.None;
            info.Archs = new string[0];
            info.Detail = "";
            return info;
        }

        static BinaryInfo Corrupt(string reason)
        {
            BinaryInfo info = new BinaryInfo();
            info.Kind = BinaryKind.Corrupt;
            info.Archs = new string[0];
            info.Detail = reason;
            return info;
        }

        static ushort ReadU16(byte[] data, int offset)
        {
            return (ushort)(data[offset] | (data[offset + 1] << 8));
        }

        static uint ReadU32(byte[] data, int offset, bool bigEndian)
        {
            if (bigEndian)
            {
                return ((uint)data[offset] << 24) | ((uint)data[offset + 1] << 16)
                     | ((uint)data[offset + 2] << 8) | data[offset + 3];
            }
            return ((uint)data[offset + 3] << 24) | ((uint)data[offset + 2] << 16)
                 | ((uint)data[offset + 1] << 8) | data[offset];
        }
    }
}
