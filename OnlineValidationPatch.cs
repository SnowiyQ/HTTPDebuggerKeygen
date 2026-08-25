using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

internal sealed class OnlineValidationPatchPlan
{
    public string FilePath { get; init; }
    public byte[] FileBytes { get; init; }
    public ulong ImageBase { get; init; }
    public IReadOnlyList<OnlineValidationPatchSite> Sites { get; init; }
    public int NotificationCallFileOffset { get; init; }
    public uint NotificationCallRva { get; init; }
    public int InvalidationCallFileOffset { get; init; }
    public uint InvalidationCallRva { get; init; }
    public bool IsAlreadyPatched { get; init; }
    public string Sha256 { get; init; }
}

internal sealed class OnlineValidationPatchSite
{
    public int CompareFileOffset { get; init; }
    public int ImmediateFileOffset { get; init; }
    public uint ImmediateRva { get; init; }
    public uint CurrentValue { get; init; }
}

internal static class OnlineValidationPatch
{
    // checkupdate2.ashx response 758 was added in v10.3+. It is consumed twice:
    // once to notify the main window to stop capture and once to overwrite the
    // local serial with "Invalid Licence Key". Both comparisons must be neutralized.
    public const uint RejectedSerialResponse = 758;
    public const uint NeutralResponse = 0x7FFFFFFE;

    const string UpdateCheckFormat = "%s/tools/checkupdate2.ashx?hash=%s&ver=%s&sn=%s";
    const int SearchBytesAfterUrlReference = 0x500;

    public static bool NeedsV10Patch(Version version)
    {
        if (version == null)
            return false;
        if (version.Major > 10)
            return true;
        if (version.Major < 10)
            return false;

        // Released files use 10.0.0.N (10.3 => 10.0.0.3), while some
        // distributions may expose the marketing version as 10.N.
        return version.Minor >= 3 || version.Revision >= 3;
    }

    public static OnlineValidationPatchPlan Analyze(string filePath)
    {
        if (string.IsNullOrWhiteSpace(filePath))
            throw new ArgumentException("HTTPDebuggerUI.exe path is required.", nameof(filePath));

        filePath = Path.GetFullPath(filePath);
        var bytes = File.ReadAllBytes(filePath);
        var pe = PortableExecutableMap.Parse(bytes);
        var marker = Encoding.ASCII.GetBytes(UpdateCheckFormat);
        var markerOffsets = FindAll(bytes, marker).ToArray();
        if (markerOffsets.Length != 1)
            throw new InvalidDataException(
                $"Expected one v10 update-check marker, found {markerOffsets.Length}. " +
                "The executable build is unsupported or already transformed.");

        var markerVa = checked(pe.ImageBase + pe.FileOffsetToRva(markerOffsets[0]));
        if (markerVa > uint.MaxValue)
            throw new InvalidDataException("Only the 32-bit HTTPDebuggerUI.exe build is supported.");

        var vaBytes = BitConverter.GetBytes((uint)markerVa);
        var urlReferences = new List<int>();
        foreach (var section in pe.ExecutableSections)
        {
            foreach (var addressOffset in FindAll(bytes, vaBytes, section.RawOffset, section.RawSize))
            {
                // Current builds load the printf-style URL with PUSH imm32.
                if (addressOffset > section.RawOffset && bytes[addressOffset - 1] == 0x68)
                    urlReferences.Add(addressOffset - 1);
            }
        }

        if (urlReferences.Count != 1)
            throw new InvalidDataException(
                $"Expected one executable reference to the update-check marker, found {urlReferences.Count}.");

        int searchStart = urlReferences[0];
        int searchEnd = Math.Min(bytes.Length, searchStart + SearchBytesAfterUrlReference);
        var sites = new List<OnlineValidationPatchSite>();

        for (int i = searchStart; i + 6 <= searchEnd; i++)
        {
            // 81 /7 id = CMP r32, imm32. A ModR/M byte of F8..FF is /7
            // with a register operand, independent of which register the compiler chose.
            if (bytes[i] != 0x81 || bytes[i + 1] < 0xF8 || bytes[i + 1] > 0xFF)
                continue;

            uint value = BitConverter.ToUInt32(bytes, i + 2);
            if (value != RejectedSerialResponse && value != NeutralResponse)
                continue;

            sites.Add(new OnlineValidationPatchSite
            {
                CompareFileOffset = i,
                ImmediateFileOffset = i + 2,
                ImmediateRva = pe.FileOffsetToRva(i + 2),
                CurrentValue = value,
            });
        }

        if (sites.Count != 2)
            throw new InvalidDataException(
                $"Expected exactly two response-758 comparisons after the update-check call, found {sites.Count}.");

        sites.Sort((left, right) => left.CompareFileOffset.CompareTo(right.CompareFileOffset));

        // The first 758 comparison builds a four-byte WM_COPYDATA payload and
        // calls SendMessageA through EDX. Merely making the comparison false is
        // not enough: the v10 receiver treats the notification itself as an
        // activation-state transition and stops capture. Suppress that one call.
        int callPatternOffset = -1;
        int callSearchEnd = Math.Min(searchEnd, sites[0].CompareFileOffset + 0x80);
        for (int i = sites[0].CompareFileOffset; i + 5 <= callSearchEnd; i++)
        {
            if (bytes[i] == 0x6A && bytes[i + 1] == 0x4A && bytes[i + 2] == 0x50 &&
                ((bytes[i + 3] == 0xFF && bytes[i + 4] == 0xD2) ||
                 (bytes[i + 3] == 0x90 && bytes[i + 4] == 0x90)))
            {
                if (callPatternOffset != -1)
                    throw new InvalidDataException("Found multiple response-758 notification call signatures.");
                callPatternOffset = i;
            }
        }

        if (callPatternOffset == -1)
            throw new InvalidDataException("The response-758 notification call signature was not found.");

        int notificationCallOffset = callPatternOffset + 3;
        bool callOriginal = bytes[notificationCallOffset] == 0xFF && bytes[notificationCallOffset + 1] == 0xD2;
        bool callPatched = bytes[notificationCallOffset] == 0x90 && bytes[notificationCallOffset + 1] == 0x90;

        var invalidMarker = Encoding.ASCII.GetBytes("Invalid Licence Key\0");
        var invalidMarkerOffsets = FindAll(bytes, invalidMarker).ToArray();
        if (invalidMarkerOffsets.Length != 1)
            throw new InvalidDataException(
                $"Expected one exact invalid-license marker, found {invalidMarkerOffsets.Length}.");
        ulong invalidMarkerVa = checked(pe.ImageBase + pe.FileOffsetToRva(invalidMarkerOffsets[0]));
        if (invalidMarkerVa > uint.MaxValue)
            throw new InvalidDataException("Only the 32-bit HTTPDebuggerUI.exe build is supported.");

        byte[] invalidVaBytes = BitConverter.GetBytes((uint)invalidMarkerVa);
        int invalidationCallOffset = -1;
        int invalidationSearchEnd = Math.Min(searchEnd, sites[1].CompareFileOffset + 0x80);
        for (int i = sites[1].CompareFileOffset; i + 10 <= invalidationSearchEnd; i++)
        {
            bool loadsInvalidMarker = bytes[i] == 0xB9 &&
                bytes[i + 1] == invalidVaBytes[0] && bytes[i + 2] == invalidVaBytes[1] &&
                bytes[i + 3] == invalidVaBytes[2] && bytes[i + 4] == invalidVaBytes[3];
            bool hasCall = bytes[i + 5] == 0xE8 ||
                (bytes[i + 5] == 0x90 && bytes[i + 6] == 0x90 && bytes[i + 7] == 0x90 &&
                 bytes[i + 8] == 0x90 && bytes[i + 9] == 0x90);
            if (!loadsInvalidMarker || !hasCall)
                continue;
            if (invalidationCallOffset != -1)
                throw new InvalidDataException("Found multiple online invalidation call signatures.");
            invalidationCallOffset = i + 5;
        }

        if (invalidationCallOffset == -1)
            throw new InvalidDataException("The online invalidation call signature was not found.");

        bool invalidationCallOriginal = bytes[invalidationCallOffset] == 0xE8;
        bool invalidationCallPatched = true;
        for (int i = 0; i < 5; i++)
            invalidationCallPatched &= bytes[invalidationCallOffset + i] == 0x90;

        bool allOriginal = sites.All(site => site.CurrentValue == RejectedSerialResponse) &&
            callOriginal && invalidationCallOriginal;
        bool allPatched = sites.All(site => site.CurrentValue == NeutralResponse) &&
            callPatched && invalidationCallPatched;
        if (!allOriginal && !allPatched)
            throw new InvalidDataException("The online-validation sites are in a mixed/partial patch state.");

        return new OnlineValidationPatchPlan
        {
            FilePath = filePath,
            FileBytes = bytes,
            ImageBase = pe.ImageBase,
            Sites = sites,
            NotificationCallFileOffset = notificationCallOffset,
            NotificationCallRva = pe.FileOffsetToRva(notificationCallOffset),
            InvalidationCallFileOffset = invalidationCallOffset,
            InvalidationCallRva = pe.FileOffsetToRva(invalidationCallOffset),
            IsAlreadyPatched = allPatched,
            Sha256 = Convert.ToHexString(SHA256.HashData(bytes)),
        };
    }

    public static byte[] CreatePatchedBytes(OnlineValidationPatchPlan plan)
    {
        var result = (byte[])plan.FileBytes.Clone();
        var replacement = BitConverter.GetBytes(NeutralResponse);
        foreach (var site in plan.Sites)
            Buffer.BlockCopy(replacement, 0, result, site.ImmediateFileOffset, replacement.Length);
        result[plan.NotificationCallFileOffset] = 0x90;
        result[plan.NotificationCallFileOffset + 1] = 0x90;
        for (int i = 0; i < 5; i++)
            result[plan.InvalidationCallFileOffset + i] = 0x90;
        return result;
    }

    public static string ApplyFilePatch(OnlineValidationPatchPlan plan)
    {
        if (plan.IsAlreadyPatched)
        {
            string existingBackup = plan.FilePath + ".httpdebuggerkeygen.bak";
            if (!File.Exists(existingBackup))
                throw new FileNotFoundException(
                    "The executable is already patched but its rollback copy is missing.", existingBackup);
            var existingBackupPlan = Analyze(existingBackup);
            if (existingBackupPlan.IsAlreadyPatched || !HasSamePatchLayout(plan, existingBackupPlan))
                throw new InvalidDataException("The rollback copy does not match the currently patched executable.");
            return existingBackup;
        }

        string backupPath = plan.FilePath + ".httpdebuggerkeygen.bak";
        if (!File.Exists(backupPath))
        {
            File.Copy(plan.FilePath, backupPath, false);
        }
        else
        {
            var backup = Analyze(backupPath);
            if (backup.IsAlreadyPatched)
                throw new InvalidDataException("Existing backup is patched; refusing to overwrite the only rollback copy.");
            if (!string.Equals(backup.Sha256, plan.Sha256, StringComparison.OrdinalIgnoreCase))
                throw new InvalidDataException("Existing rollback copy belongs to a different executable build.");
        }

        var patched = CreatePatchedBytes(plan);
        string temporaryPath = plan.FilePath + ".httpdebuggerkeygen.tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            File.WriteAllBytes(temporaryPath, patched);
            File.Move(temporaryPath, plan.FilePath, true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }

        return backupPath;
    }

    public static string RestoreFile(string filePath)
    {
        filePath = Path.GetFullPath(filePath);
        string backupPath = filePath + ".httpdebuggerkeygen.bak";
        if (!File.Exists(backupPath))
            throw new FileNotFoundException("Rollback copy not found.", backupPath);

        // Confirm that the rollback copy is structurally the original build.
        var current = Analyze(filePath);
        var backup = Analyze(backupPath);
        if (backup.IsAlreadyPatched)
            throw new InvalidDataException("Rollback copy contains the v10 patch and cannot restore the original behavior.");
        if (!HasSamePatchLayout(current, backup))
            throw new InvalidDataException("Rollback copy does not match the installed executable layout.");

        string temporaryPath = filePath + ".httpdebuggerkeygen.restore-" + Guid.NewGuid().ToString("N");
        try
        {
            File.Copy(backupPath, temporaryPath, true);
            File.Move(temporaryPath, filePath, true);
        }
        finally
        {
            if (File.Exists(temporaryPath))
                File.Delete(temporaryPath);
        }
        return backupPath;
    }

    static bool HasSamePatchLayout(OnlineValidationPatchPlan left, OnlineValidationPatchPlan right)
    {
        if (left.FileBytes.Length != right.FileBytes.Length ||
            left.NotificationCallFileOffset != right.NotificationCallFileOffset ||
            left.InvalidationCallFileOffset != right.InvalidationCallFileOffset ||
            left.Sites.Count != right.Sites.Count)
            return false;

        for (int i = 0; i < left.Sites.Count; i++)
        {
            if (left.Sites[i].ImmediateFileOffset != right.Sites[i].ImmediateFileOffset ||
                left.Sites[i].ImmediateRva != right.Sites[i].ImmediateRva)
                return false;
        }
        return true;
    }

    static IEnumerable<int> FindAll(byte[] haystack, byte[] needle, int start = 0, int count = -1)
    {
        if (needle.Length == 0)
            yield break;
        int end = count < 0 ? haystack.Length : Math.Min(haystack.Length, start + count);
        for (int i = start; i + needle.Length <= end; i++)
        {
            bool equal = true;
            for (int j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] == needle[j])
                    continue;
                equal = false;
                break;
            }
            if (equal)
                yield return i;
        }
    }

    sealed class PortableExecutableMap
    {
        public ulong ImageBase { get; init; }
        public IReadOnlyList<Section> Sections { get; init; }
        public IEnumerable<Section> ExecutableSections =>
            Sections.Where(section => (section.Characteristics & 0x20000000u) != 0);

        public uint FileOffsetToRva(int fileOffset)
        {
            foreach (var section in Sections)
            {
                if (fileOffset < section.RawOffset || fileOffset >= section.RawOffset + section.RawSize)
                    continue;
                return checked(section.VirtualAddress + (uint)(fileOffset - section.RawOffset));
            }
            throw new InvalidDataException($"File offset 0x{fileOffset:X} is not mapped by a PE section.");
        }

        public static PortableExecutableMap Parse(byte[] bytes)
        {
            if (bytes.Length < 0x100 || bytes[0] != (byte)'M' || bytes[1] != (byte)'Z')
                throw new InvalidDataException("Not a PE executable (missing MZ header).");

            int peOffset = checked((int)ReadUInt32(bytes, 0x3C));
            if (peOffset < 0 || peOffset + 24 > bytes.Length ||
                bytes[peOffset] != (byte)'P' || bytes[peOffset + 1] != (byte)'E' ||
                bytes[peOffset + 2] != 0 || bytes[peOffset + 3] != 0)
                throw new InvalidDataException("Not a PE executable (missing PE signature).");

            int sectionCount = ReadUInt16(bytes, peOffset + 6);
            int optionalSize = ReadUInt16(bytes, peOffset + 20);
            int optionalOffset = peOffset + 24;
            ushort magic = ReadUInt16(bytes, optionalOffset);
            ulong imageBase = magic switch
            {
                0x10B => ReadUInt32(bytes, optionalOffset + 28),
                0x20B => ReadUInt64(bytes, optionalOffset + 24),
                _ => throw new InvalidDataException($"Unsupported PE optional-header magic 0x{magic:X}.")
            };

            int sectionOffset = checked(optionalOffset + optionalSize);
            var sections = new List<Section>(sectionCount);
            for (int i = 0; i < sectionCount; i++)
            {
                int offset = checked(sectionOffset + i * 40);
                if (offset + 40 > bytes.Length)
                    throw new InvalidDataException("Truncated PE section table.");
                sections.Add(new Section
                {
                    VirtualAddress = ReadUInt32(bytes, offset + 12),
                    RawSize = checked((int)ReadUInt32(bytes, offset + 16)),
                    RawOffset = checked((int)ReadUInt32(bytes, offset + 20)),
                    Characteristics = ReadUInt32(bytes, offset + 36),
                });
            }

            return new PortableExecutableMap { ImageBase = imageBase, Sections = sections };
        }

        static ushort ReadUInt16(byte[] bytes, int offset) => BitConverter.ToUInt16(bytes, offset);
        static uint ReadUInt32(byte[] bytes, int offset) => BitConverter.ToUInt32(bytes, offset);
        static ulong ReadUInt64(byte[] bytes, int offset) => BitConverter.ToUInt64(bytes, offset);
    }

    sealed class Section
    {
        public uint VirtualAddress { get; init; }
        public int RawSize { get; init; }
        public int RawOffset { get; init; }
        public uint Characteristics { get; init; }
    }
}
