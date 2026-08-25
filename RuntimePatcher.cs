using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

internal static class RuntimePatcher
{
    const uint CreateSuspended = 0x00000004;
    const uint PageExecuteReadWrite = 0x40;

    public static int LaunchPatched(OnlineValidationPatchPlan plan)
    {
        var startup = new STARTUPINFO
        {
            cb = Marshal.SizeOf<STARTUPINFO>(),
        };

        string workingDirectory = Path.GetDirectoryName(plan.FilePath) ?? Environment.CurrentDirectory;
        if (!CreateProcessW(
                plan.FilePath,
                null,
                IntPtr.Zero,
                IntPtr.Zero,
                false,
                CreateSuspended,
                IntPtr.Zero,
                workingDirectory,
                ref startup,
                out var processInfo))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "CreateProcessW failed.");

        try
        {
            IntPtr moduleBase = FindSuspendedImageBase(processInfo.hProcess);
            var replacement = BitConverter.GetBytes(OnlineValidationPatch.NeutralResponse);

            foreach (var site in plan.Sites)
            {
                IntPtr address = new IntPtr(checked(moduleBase.ToInt64() + site.ImmediateRva));
                if (!VirtualProtectEx(
                        processInfo.hProcess,
                        address,
                        (UIntPtr)replacement.Length,
                        PageExecuteReadWrite,
                        out uint oldProtection))
                    throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtectEx failed.");

                try
                {
                    if (!WriteProcessMemory(
                            processInfo.hProcess,
                            address,
                            replacement,
                            replacement.Length,
                            out var bytesWritten) || bytesWritten.ToInt64() != replacement.Length)
                        throw new Win32Exception(Marshal.GetLastWin32Error(), "WriteProcessMemory failed.");
                }
                finally
                {
                    VirtualProtectEx(
                        processInfo.hProcess,
                        address,
                        (UIntPtr)replacement.Length,
                        oldProtection,
                        out _);
                }
            }

            WriteRemoteCode(
                processInfo.hProcess,
                new IntPtr(checked(moduleBase.ToInt64() + plan.NotificationCallRva)),
                new byte[] { 0x90, 0x90 });
            WriteRemoteCode(
                processInfo.hProcess,
                new IntPtr(checked(moduleBase.ToInt64() + plan.InvalidationCallRva)),
                new byte[] { 0x90, 0x90, 0x90, 0x90, 0x90 });

            if (!FlushInstructionCache(processInfo.hProcess, IntPtr.Zero, UIntPtr.Zero))
                throw new Win32Exception(Marshal.GetLastWin32Error(), "FlushInstructionCache failed.");

            uint resumeResult = ResumeThread(processInfo.hThread);
            if (resumeResult == uint.MaxValue)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "ResumeThread failed.");

            return processInfo.dwProcessId;
        }
        catch
        {
            // Never leave behind an unpatched process that can invalidate the
            // registry value a few seconds later.
            TerminateProcess(processInfo.hProcess, 1);
            throw;
        }
        finally
        {
            CloseHandle(processInfo.hThread);
            CloseHandle(processInfo.hProcess);
        }
    }

    static void WriteRemoteCode(IntPtr process, IntPtr address, byte[] replacement)
    {
        if (!VirtualProtectEx(
                process,
                address,
                (UIntPtr)replacement.Length,
                PageExecuteReadWrite,
                out uint oldProtection))
            throw new Win32Exception(Marshal.GetLastWin32Error(), "VirtualProtectEx failed.");

        try
        {
            if (!WriteProcessMemory(
                    process,
                    address,
                    replacement,
                    replacement.Length,
                    out var bytesWritten) || bytesWritten.ToInt64() != replacement.Length)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "WriteProcessMemory failed.");
        }
        finally
        {
            VirtualProtectEx(
                process,
                address,
                (UIntPtr)replacement.Length,
                oldProtection,
                out _);
        }
    }

    static IntPtr FindSuspendedImageBase(IntPtr process)
    {
        int status = NtQueryInformationProcess(
            process,
            26, // ProcessWow64Information
            out IntPtr wow64Peb,
            (uint)IntPtr.Size,
            out _);
        if (status == 0 && wow64Peb != IntPtr.Zero)
        {
            byte[] imageBaseBytes = new byte[4];
            if (!ReadProcessMemory(
                    process,
                    new IntPtr(wow64Peb.ToInt64() + 8),
                    imageBaseBytes,
                    imageBaseBytes.Length,
                    out var bytesRead) || bytesRead.ToInt64() != imageBaseBytes.Length)
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Reading the WOW64 PEB image base failed.");
            return new IntPtr(BitConverter.ToInt32(imageBaseBytes, 0));
        }

        throw new InvalidOperationException(
            $"Unable to resolve the suspended WOW64 image base (NTSTATUS 0x{status:X8}).");
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct STARTUPINFO
    {
        public int cb;
        public string lpReserved;
        public string lpDesktop;
        public string lpTitle;
        public int dwX;
        public int dwY;
        public int dwXSize;
        public int dwYSize;
        public int dwXCountChars;
        public int dwYCountChars;
        public int dwFillAttribute;
        public int dwFlags;
        public short wShowWindow;
        public short cbReserved2;
        public IntPtr lpReserved2;
        public IntPtr hStdInput;
        public IntPtr hStdOutput;
        public IntPtr hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct PROCESS_INFORMATION
    {
        public IntPtr hProcess;
        public IntPtr hThread;
        public int dwProcessId;
        public int dwThreadId;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcessW(
        string lpApplicationName,
        StringBuilder lpCommandLine,
        IntPtr lpProcessAttributes,
        IntPtr lpThreadAttributes,
        bool bInheritHandles,
        uint dwCreationFlags,
        IntPtr lpEnvironment,
        string lpCurrentDirectory,
        ref STARTUPINFO lpStartupInfo,
        out PROCESS_INFORMATION lpProcessInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool VirtualProtectEx(
        IntPtr hProcess,
        IntPtr lpAddress,
        UIntPtr dwSize,
        uint flNewProtect,
        out uint lpflOldProtect);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool WriteProcessMemory(
        IntPtr hProcess,
        IntPtr lpBaseAddress,
        byte[] lpBuffer,
        int nSize,
        out IntPtr lpNumberOfBytesWritten);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool ReadProcessMemory(
        IntPtr hProcess,
        IntPtr lpBaseAddress,
        byte[] lpBuffer,
        int nSize,
        out IntPtr lpNumberOfBytesRead);

    [DllImport("ntdll.dll")]
    static extern int NtQueryInformationProcess(
        IntPtr processHandle,
        int processInformationClass,
        out IntPtr processInformation,
        uint processInformationLength,
        out uint returnLength);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool FlushInstructionCache(IntPtr hProcess, IntPtr lpBaseAddress, UIntPtr dwSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint ResumeThread(IntPtr hThread);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool TerminateProcess(IntPtr hProcess, uint uExitCode);

    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool CloseHandle(IntPtr hObject);
}
