// Build Arch Guard: fails a Unity standalone build when the produced binaries
// do not have the CPU architecture you expect.
//
// Install: copy this "Editor" folder to "Assets/Editor/BuildArchGuard/".
// Settings: ProjectSettings/BuildArchGuard.json (created on first use).
//
// NOTE: this script has not yet been exercised inside a Unity Editor by the
// maintainers. See the README section "Verification status".

using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using System.Text.RegularExpressions;
using UnityEditor;
using UnityEditor.Build;
using UnityEditor.Build.Reporting;
using UnityEngine;

namespace SpencerStudio.BuildArchGuard
{
    [Serializable]
    public sealed class BuildArchGuardSettings
    {
        public const string FilePath = "ProjectSettings/BuildArchGuard.json";

        /// <summary>Master switch for the post-build check.</summary>
        public bool enabled = true;

        /// <summary>Expected architecture of 64-bit Windows players: "x64", "arm64" or "any".</summary>
        public string windows64Expect = "x64";

        /// <summary>Expected architecture of macOS players: "arm64", "x86_64", "universal" or "any".</summary>
        public string macExpect = "arm64";

        /// <summary>Globs (* and ?) matched against file names and build-relative paths.</summary>
        public string[] ignore = new string[0];

        public static BuildArchGuardSettings Load()
        {
            BuildArchGuardSettings settings = new BuildArchGuardSettings();
            try
            {
                if (File.Exists(FilePath))
                {
                    JsonUtility.FromJsonOverwrite(File.ReadAllText(FilePath), settings);
                }
            }
            catch (Exception exception)
            {
                Debug.LogWarning("[BuildArchGuard] Could not read " + FilePath + ", using defaults: " + exception.Message);
            }
            if (settings.ignore == null) settings.ignore = new string[0];
            return settings;
        }

        public void Save()
        {
            File.WriteAllText(FilePath, JsonUtility.ToJson(this, true) + "\n");
        }
    }

    public sealed class BuildArchGuard : IPostprocessBuildWithReport
    {
        const string MenuRoot = "Tools/Build Arch Guard/";
        const string LogPrefix = "[BuildArchGuard] ";

        // Run late so that binaries copied by other post-process steps are checked too.
        public int callbackOrder { get { return 10000; } }

        public void OnPostprocessBuild(BuildReport report)
        {
            BuildArchGuardSettings settings = BuildArchGuardSettings.Load();
            if (!settings.enabled) return;

            BuildTarget target = report.summary.platform;
            string outputPath = report.summary.outputPath;
            string expect = ExpectationFor(target, settings);
            if (expect == null || expect == "any") return;

            List<string> files = CollectFiles(target, outputPath);
            string root = RootOf(target, outputPath);
            List<string> problems = new List<string>();
            int checkedCount = Check(target, expect, files, root, settings.ignore, problems);

            if (problems.Count > 0)
            {
                StringBuilder message = new StringBuilder();
                message.Append(LogPrefix).Append("Build for ").Append(target)
                       .Append(" does not match the expected architecture '").Append(expect).Append("':\n");
                foreach (string problem in problems) message.Append("  ").Append(problem).Append('\n');
                message.Append("Change the build architecture (menu: ").Append(MenuRoot)
                       .Append("Pin Architectures) or edit ").Append(BuildArchGuardSettings.FilePath).Append('.');
                throw new BuildFailedException(message.ToString());
            }

            if (checkedCount == 0)
            {
                Debug.LogWarning(LogPrefix + "No native binaries were found under " + root + "; nothing was checked.");
            }
            else
            {
                Debug.Log(LogPrefix + checkedCount + " native binaries match '" + expect + "' (" + target + ").");
            }
        }

        // ---- expectation and evaluation (no Editor state involved) -------------

        public static string ExpectationFor(BuildTarget target, BuildArchGuardSettings settings)
        {
            switch (target)
            {
                case BuildTarget.StandaloneWindows64: return Normalize(settings.windows64Expect);
                case BuildTarget.StandaloneWindows: return "x86";
                case BuildTarget.StandaloneOSX: return Normalize(settings.macExpect);
                default: return null;
            }
        }

        static string Normalize(string value)
        {
            if (string.IsNullOrEmpty(value)) return "any";
            value = value.Trim().ToLowerInvariant();
            if (value == "x86-64" || value == "amd64") return "x64";
            return value;
        }

        /// <summary>
        /// Returns null when the binary is acceptable, otherwise a description
        /// of the problem. Pure function.
        /// </summary>
        public static string Evaluate(BinaryInfo info, bool windows, string expect)
        {
            if (info.Kind == BinaryKind.Corrupt) return "unreadable header (" + info.Detail + ")";
            if (windows)
            {
                if (info.Kind != BinaryKind.Pe || info.Managed) return null;
                return info.HasArch(expect) ? null : "expected " + expect + ", found " + info.ArchText;
            }

            if (info.Kind != BinaryKind.MachO) return null;
            bool ok;
            if (expect == "universal") ok = info.HasArch("arm64") && info.HasArch("x86_64");
            else if (expect == "x64" || expect == "x86_64") ok = info.HasArch("x86_64");
            else ok = info.HasArch(expect);
            return ok ? null : "expected " + expect + ", found " + info.ArchText;
        }

        static int Check(BuildTarget target, string expect, List<string> files, string root,
                         string[] ignore, List<string> problems)
        {
            bool windows = target != BuildTarget.StandaloneOSX;
            int checkedCount = 0;
            foreach (string file in files)
            {
                string relative = RelativePath(root, file);
                if (IsIgnored(relative, ignore)) continue;

                byte[] head = ReadHead(file);
                bool startsLikePe = head.Length >= 2 && head[0] == (byte)'M' && head[1] == (byte)'Z';
                BinaryInfo info = ArchHeader.Detect(head);
                if (info.Kind == BinaryKind.None) continue;
                if (windows)
                {
                    if (info.Kind == BinaryKind.MachO) continue;
                    // A data file that merely starts with "MZ" is not a broken executable.
                    if (info.Kind == BinaryKind.Corrupt && !HasPeExtension(file)) continue;
                }
                else if (startsLikePe)
                {
                    continue; // managed assemblies inside the .app are not Mach-O
                }

                string problem = Evaluate(info, windows, expect);
                if (problem != null) problems.Add(relative + ": " + problem);
                else if (!info.Managed) checkedCount++;
            }
            return checkedCount;
        }

        // ---- file collection ---------------------------------------------------

        static string RootOf(BuildTarget target, string outputPath)
        {
            if (target == BuildTarget.StandaloneOSX)
            {
                if (Directory.Exists(outputPath)) return outputPath;
                if (Directory.Exists(outputPath + ".app")) return outputPath + ".app";
                return outputPath;
            }
            string directory = Path.GetDirectoryName(outputPath);
            return string.IsNullOrEmpty(directory) ? "." : directory;
        }

        static List<string> CollectFiles(BuildTarget target, string outputPath)
        {
            List<string> result = new List<string>();
            string root = RootOf(target, outputPath);
            if (!Directory.Exists(root)) return result;

            bool windows = target != BuildTarget.StandaloneOSX;
            foreach (string file in Directory.GetFiles(root, "*", SearchOption.AllDirectories))
            {
                string normalized = file.Replace('\\', '/');
                // Debug-only folders that Unity writes next to the player.
                if (normalized.Contains("_DoNotShip/") || normalized.Contains("_ButDontShipItWithYourGame/")) continue;
                if (windows && !HasPeExtension(file)) continue;
                result.Add(file);
            }
            return result;
        }

        static bool HasPeExtension(string path)
        {
            return path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)
                || path.EndsWith(".dll", StringComparison.OrdinalIgnoreCase);
        }

        static byte[] ReadHead(string path)
        {
            try
            {
                using (FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
                {
                    int wanted = (int)Math.Min(stream.Length, ArchHeader.RecommendedHeadSize);
                    byte[] buffer = new byte[wanted];
                    int total = 0;
                    while (total < wanted)
                    {
                        int read = stream.Read(buffer, total, wanted - total);
                        if (read <= 0) break;
                        total += read;
                    }
                    if (total < wanted) Array.Resize(ref buffer, total);
                    return buffer;
                }
            }
            catch (Exception)
            {
                return new byte[0];
            }
        }

        static string RelativePath(string root, string file)
        {
            string normalizedRoot = root.Replace('\\', '/').TrimEnd('/') + "/";
            string normalizedFile = file.Replace('\\', '/');
            return normalizedFile.StartsWith(normalizedRoot, StringComparison.Ordinal)
                ? normalizedFile.Substring(normalizedRoot.Length)
                : normalizedFile;
        }

        public static bool IsIgnored(string relativePath, string[] patterns)
        {
            if (patterns == null) return false;
            string name = relativePath.Substring(relativePath.LastIndexOf('/') + 1);
            foreach (string pattern in patterns)
            {
                if (string.IsNullOrEmpty(pattern)) continue;
                string regex = "^" + Regex.Escape(pattern).Replace("\\*", ".*").Replace("\\?", ".") + "$";
                if (Regex.IsMatch(relativePath, regex) || Regex.IsMatch(name, regex)) return true;
            }
            return false;
        }

        // ---- menu --------------------------------------------------------------

        [MenuItem(MenuRoot + "Enabled")]
        static void ToggleEnabled()
        {
            BuildArchGuardSettings settings = BuildArchGuardSettings.Load();
            settings.enabled = !settings.enabled;
            settings.Save();
            Debug.Log(LogPrefix + "Post-build check " + (settings.enabled ? "enabled" : "disabled") + ".");
        }

        [MenuItem(MenuRoot + "Enabled", true)]
        static bool ToggleEnabledValidate()
        {
            Menu.SetChecked(MenuRoot + "Enabled", BuildArchGuardSettings.Load().enabled);
            return true;
        }

        [MenuItem(MenuRoot + "Pin Architectures (Windows x64, macOS arm64)")]
        static void PinArchitectures()
        {
            // The two switches are separate per-platform settings. Setting only
            // one of them, or a shared one, is how a Windows fix can silently
            // turn the next Mac build into an Intel-only build.
            Debug.Log(LogPrefix + SetArchitecture("UnityEditor.WindowsStandalone.UserBuildSettings", "x64", "Windows"));
            Debug.Log(LogPrefix + SetArchitecture("UnityEditor.OSXStandalone.UserBuildSettings", "ARM64", "macOS"));

            BuildArchGuardSettings settings = BuildArchGuardSettings.Load();
            settings.windows64Expect = "x64";
            settings.macExpect = "arm64";
            settings.Save();
            Debug.Log(LogPrefix + "Expectations saved to " + BuildArchGuardSettings.FilePath
                      + " (windows64Expect=x64, macExpect=arm64).");
        }

        [MenuItem(MenuRoot + "Log Current Architecture Settings")]
        static void LogCurrent()
        {
            BuildArchGuardSettings settings = BuildArchGuardSettings.Load();
            Debug.Log(LogPrefix + "enabled=" + settings.enabled
                      + ", windows64Expect=" + settings.windows64Expect
                      + ", macExpect=" + settings.macExpect
                      + ", ignore=[" + string.Join(", ", settings.ignore) + "]\n"
                      + "Windows editor setting: " + GetArchitecture("UnityEditor.WindowsStandalone.UserBuildSettings") + "\n"
                      + "macOS editor setting: " + GetArchitecture("UnityEditor.OSXStandalone.UserBuildSettings"));
        }

        // ---- reflection helpers ------------------------------------------------
        //
        // The per-platform "architecture" properties live in optional platform
        // modules, and both their presence and their enum type differ between
        // Unity versions. Reflection keeps this file compiling everywhere.

        static PropertyInfo FindArchitectureProperty(string typeName)
        {
            foreach (Assembly assembly in AppDomain.CurrentDomain.GetAssemblies())
            {
                Type type = null;
                try { type = assembly.GetType(typeName, false); }
                catch (Exception) { /* dynamic or broken assembly: ignore */ }
                if (type == null) continue;
                return type.GetProperty("architecture",
                    BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static);
            }
            return null;
        }

        static string GetArchitecture(string typeName)
        {
            try
            {
                PropertyInfo property = FindArchitectureProperty(typeName);
                if (property == null || !property.CanRead) return "(not available in this Unity version or module not installed)";
                object value = property.GetValue(null, null);
                return value == null ? "(null)" : value.ToString();
            }
            catch (Exception exception)
            {
                return "(could not read: " + exception.GetType().Name + ")";
            }
        }

        static string SetArchitecture(string typeName, string wanted, string label)
        {
            try
            {
                PropertyInfo property = FindArchitectureProperty(typeName);
                if (property == null || !property.CanWrite)
                {
                    return label + ": no architecture switch found (" + typeName
                         + "). This Unity version has no such setting, or the platform module is not installed. Nothing changed.";
                }

                object value;
                Type propertyType = property.PropertyType;
                if (propertyType.IsEnum)
                {
                    string match = null;
                    foreach (string name in Enum.GetNames(propertyType))
                    {
                        if (string.Equals(name, wanted, StringComparison.OrdinalIgnoreCase)) match = name;
                    }
                    if (match == null)
                    {
                        return label + ": '" + wanted + "' is not one of ["
                             + string.Join(", ", Enum.GetNames(propertyType)) + "]. Nothing changed.";
                    }
                    value = Enum.Parse(propertyType, match);
                }
                else if (propertyType == typeof(string))
                {
                    value = wanted;
                }
                else
                {
                    return label + ": unsupported setting type " + propertyType.Name + ". Nothing changed.";
                }

                property.SetValue(null, value, null);
                return label + ": architecture set to " + GetArchitecture(typeName) + ".";
            }
            catch (Exception exception)
            {
                Exception inner = exception.InnerException ?? exception;
                return label + ": could not set architecture (" + inner.GetType().Name + ": " + inner.Message + ").";
            }
        }
    }
}
