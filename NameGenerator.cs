using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;

class NameGenerator
{
    [DllImport("kernel32.dll", CharSet = CharSet.Ansi, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformationA(
        [MarshalAs(UnmanagedType.LPStr)] string lpRootPathName,
        StringBuilder lpVolumeNameBuffer, uint nVolumeNameSize,
        out uint lpVolumeSerialNumber,
        out uint lpMaximumComponentLength,
        out uint lpFileSystemFlags,
        StringBuilder lpFileSystemNameBuffer, uint nFileSystemNameSize);

    [DllImport("kernel32.dll")]
    private static extern uint GetVersion();

    public string InstallPath { get; set; }
    public string FileVersionOverride { get; set; }
    public uint LastVersionInt { get; private set; }
    public uint LastVolumeOrVersion { get; private set; }
    public string LastFileVersion { get; private set; }
    public string ResolvedInstallPath { get; private set; }
    public Version ParsedFileVersion { get; private set; }

    static readonly string[] DefaultExeCandidates =
    {
        @"C:\Program Files (x86)\HTTPDebuggerPro\HTTPDebuggerUI.exe",
        @"C:\Program Files\HTTPDebuggerPro\HTTPDebuggerUI.exe",
    };

    string ReadFileVersion()
    {
        if (!string.IsNullOrEmpty(FileVersionOverride))
        {
            LastFileVersion = FileVersionOverride;
            ParsedFileVersion = ParseVersion(FileVersionOverride);
            if (!string.IsNullOrEmpty(InstallPath))
                ResolvedInstallPath = Path.GetFullPath(InstallPath);
            return FileVersionOverride;
        }

        var exe = InstallPath;
        if (exe == null)
            foreach (var p in DefaultExeCandidates)
                if (File.Exists(p)) { exe = p; break; }

        if (exe == null)
            throw new FileNotFoundException(
                "HTTPDebuggerUI.exe not found. Pass --exe <path> or --ver <version>.");

        exe = Path.GetFullPath(exe);
        if (!File.Exists(exe))
            throw new FileNotFoundException("HTTPDebuggerUI.exe not found.", exe);

        var info = FileVersionInfo.GetVersionInfo(exe);
        LastFileVersion = info.FileVersion ?? throw new InvalidOperationException(
            "FileVersion missing from " + exe);
        ParsedFileVersion = ParseVersion(LastFileVersion);
        ResolvedInstallPath = exe;
        return LastFileVersion;
    }

    static Version ParseVersion(string value)
    {
        var match = Regex.Match(value ?? string.Empty, @"\d+(?:\.\d+){1,3}");
        if (!match.Success || !Version.TryParse(match.Value, out var version))
            throw new FormatException("Unable to parse HTTP Debugger FileVersion: " + value);
        return version;
    }

    static uint VersionStringToInt(string fileVersion)
    {
        var digits = new StringBuilder(fileVersion.Length);
        foreach (var c in fileVersion)
            if (c >= '0' && c <= '9') digits.Append(c);
        return digits.Length == 0 ? 0u : uint.Parse(digits.ToString());
    }

    static uint ReadVolumeSerial(string driveLetter)
    {
        var label = new StringBuilder(256);
        var fs = new StringBuilder(256);
        bool ok = GetVolumeInformationA(
            driveLetter + ":\\", label, (uint)label.Capacity,
            out uint vsn, out _, out _,
            fs, (uint)fs.Capacity);
        return ok ? vsn : GetVersion();
    }

    public string Create()
    {
        uint versionInt = VersionStringToInt(ReadFileVersion());
        uint vsn = ReadVolumeSerial("C");

        LastVersionInt = versionInt;
        LastVolumeOrVersion = vsn;

        uint id = versionInt ^ ((~vsn >> 1) + 736) ^ 0x590D4u;
        return $"SN{id}";
    }
}
