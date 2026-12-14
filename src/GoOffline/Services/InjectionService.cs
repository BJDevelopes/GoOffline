using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace GoOffline.Services;

/// <summary>
/// Why Hard mode fails on a given PID. The caller uses this to show a specific message:
/// Sandbox and Protected are permanent; everything else is worth retrying.
/// </summary>
public enum InjectResult
{
    Ok,
    AlreadyHooked,
    Sandbox,       // UWP / AppContainer — CreateRemoteThread refused by design.
    Protected,     // Game anti-cheat / antivirus / DRM — OpenProcess denied by the kernel.
    Transient,     // Something else (process exiting, momentary access denial). Retry.
    HookDllMissing,
}

public static class InjectionService
{
    private const int ProcessCreateThread      = 0x0002;
    private const int ProcessQueryInformation  = 0x0400;
    private const int ProcessVmOperation       = 0x0008;
    private const int ProcessVmWrite           = 0x0020;
    private const int ProcessVmRead            = 0x0010;
    private const int AllAccess = ProcessCreateThread | ProcessQueryInformation |
                                  ProcessVmOperation | ProcessVmWrite | ProcessVmRead;

    private const uint MemCommit = 0x1000, MemReserve = 0x2000, MemRelease = 0x8000;
    private const uint PageReadWrite = 0x04;
    private const int ErrorAccessDenied = 5;

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(int access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr VirtualAllocEx(IntPtr p, IntPtr addr, uint size, uint type, uint protect);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool VirtualFreeEx(IntPtr p, IntPtr addr, uint size, uint type);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool WriteProcessMemory(IntPtr p, IntPtr addr, byte[] buf, uint size, out IntPtr written);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr CreateRemoteThread(IntPtr p, IntPtr attrs, uint stack,
        IntPtr start, IntPtr param, uint flags, IntPtr tid);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint WaitForSingleObject(IntPtr h, uint ms);
    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern IntPtr GetModuleHandleW(string name);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr GetProcAddress(IntPtr mod, string proc);
    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool IsWow64Process(IntPtr p, out bool wow64);

    // --- Process classification --------------------------------------------------

    // IsProtectedProcess info via NtQueryInformationProcess(ProcessProtectionInformation=61).
    [StructLayout(LayoutKind.Sequential)]
    private struct PsProtection { public byte Level; }

    [DllImport("ntdll.dll")]
    private static extern int NtQueryInformationProcess(IntPtr h, int infoClass, ref PsProtection buf, int len, out int ret);

    // GetTokenInformation(TokenIsAppContainer=29).
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool OpenProcessToken(IntPtr h, uint access, out IntPtr tok);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool GetTokenInformation(IntPtr tok, int cls, out int buf, int len, out int ret);
    private const uint TokenQuery = 0x8;
    private const int TokenIsAppContainer = 29;

    public static bool IsAppContainer(int pid)
    {
        var h = OpenProcess(ProcessQueryInformation, false, pid);
        if (h == IntPtr.Zero) return false;
        try
        {
            if (!OpenProcessToken(h, TokenQuery, out var tok)) return false;
            try { return GetTokenInformation(tok, TokenIsAppContainer, out int ac, 4, out _) && ac != 0; }
            finally { CloseHandle(tok); }
        }
        finally { CloseHandle(h); }
    }

    public static bool IsProtected(int pid)
    {
        var h = OpenProcess(ProcessQueryInformation, false, pid);
        if (h == IntPtr.Zero) return false;
        try
        {
            var p = new PsProtection();
            return NtQueryInformationProcess(h, 61, ref p, 1, out _) == 0 && p.Level != 0;
        }
        finally { CloseHandle(h); }
    }

    public static string? HookDllPathFor(int pid)
    {
        bool target32 = IsProcess32Bit(pid);
        string baseDir = Path.Combine(AppContext.BaseDirectory, "native");
        string name = target32 ? "GoOfflineHook32.dll" : "GoOfflineHook64.dll";
        string path = Path.Combine(baseDir, name);
        return File.Exists(path) ? path : null;
    }

    private static bool IsProcess32Bit(int pid)
    {
        if (!Environment.Is64BitOperatingSystem) return true;
        IntPtr h = OpenProcess(ProcessQueryInformation, false, pid);
        if (h == IntPtr.Zero) return false;
        try { return IsWow64Process(h, out bool wow) && wow; }
        finally { CloseHandle(h); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetExitCodeThread(IntPtr thread, out uint code);

    /// <summary>Tell a hooked process to behave online again (or offline). No-op if it isn't hooked.</summary>
    public static void SetOnline(int pid, bool online)
    {
        if (!EventWaitHandle.TryOpenExisting($@"Global\GoOffline.online.{pid}", out var handle)) return;
        using (handle)
        {
            if (online) handle.Set(); else handle.Reset();
        }
    }

    private static readonly List<FileStream> HookLocks = new();

    /// <summary>
    /// Hold the hook DLLs open (read-share only) so they can't be swapped while we load them
    /// into elevated and SYSTEM processes.
    /// </summary>
    public static void LockHookDlls()
    {
        foreach (var name in new[] { "GoOfflineHook64.dll", "GoOfflineHook32.dll" })
        {
            var path = Path.Combine(AppContext.BaseDirectory, "native", name);
            if (File.Exists(path))
                HookLocks.Add(new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read));
        }
    }

    // --- Injection ---------------------------------------------------------------

    /// <summary>Inject the hook DLL into one PID. Never throws; returns a reason the caller can act on.</summary>
    public static InjectResult Inject(int pid)
    {
        var result = TryInject(pid);
        Diagnostics.Hooked(pid, result);
        return result;
    }

    private static InjectResult TryInject(int pid)
    {
        if (IsAppContainer(pid)) return InjectResult.Sandbox;
        if (IsProtected(pid))    return InjectResult.Protected;

        var dll = HookDllPathFor(pid);
        if (dll == null) return InjectResult.HookDllMissing;

        IntPtr proc = OpenProcess(AllAccess, false, pid);
        if (proc == IntPtr.Zero)
            return Marshal.GetLastWin32Error() == ErrorAccessDenied ? InjectResult.Protected : InjectResult.Transient;

        IntPtr remote = IntPtr.Zero;
        try
        {
            byte[] bytes = Encoding.Unicode.GetBytes(dll + "\0");
            remote = VirtualAllocEx(proc, IntPtr.Zero, (uint)bytes.Length,
                                    MemCommit | MemReserve, PageReadWrite);
            if (remote == IntPtr.Zero) return InjectResult.Transient;

            if (!WriteProcessMemory(proc, remote, bytes, (uint)bytes.Length, out _))
                return InjectResult.Transient;

            IntPtr k32 = GetModuleHandleW("kernel32.dll");
            IntPtr loadLib = GetProcAddress(k32, "LoadLibraryW");
            if (loadLib == IntPtr.Zero) return InjectResult.Transient;

            Diagnostics.Expect(pid); // its hooks start logging as soon as the thread runs
            IntPtr thread = CreateRemoteThread(proc, IntPtr.Zero, 0, loadLib, remote, 0, IntPtr.Zero);
            if (thread == IntPtr.Zero)
                return Marshal.GetLastWin32Error() == ErrorAccessDenied ? InjectResult.Protected : InjectResult.Transient;

            WaitForSingleObject(thread, 10000);
            // LoadLibrary returns null when the target can't read the DLL.
            bool loaded = GetExitCodeThread(thread, out uint module) && module != 0;
            CloseHandle(thread);
            if (!loaded) return InjectResult.Transient;
            SetOnline(pid, false); // re-arm a hook released earlier
            return InjectResult.Ok;
        }
        finally
        {
            if (remote != IntPtr.Zero) VirtualFreeEx(proc, remote, 0, MemRelease);
            CloseHandle(proc);
        }
    }

    public record struct InjectSummary(int Ok, int Sandbox, int Protected_, int Transient, int Missing)
    {
        public int Total => Ok + Sandbox + Protected_ + Transient + Missing;
        public bool AnyPermanent => Sandbox > 0 || Protected_ > 0;
        public string? Blurb =>
            Total == 0            ? null :
            Sandbox   > 0         ? "runs in a sandbox (UWP/Store) — Hard mode can't attach, firewall still blocks it" :
            Protected_ > 0        ? "process is protected (anti-cheat/antivirus) — Hard mode can't attach, firewall still blocks it" :
            Missing > 0           ? "hook DLL missing — rebuild native/GoOfflineHook" :
            Ok > 0 && Transient == 0 ? $"hooked {Ok} process(es)" :
            Ok > 0                ? $"hooked {Ok}/{Total}, retrying rest" :
            "nothing to hook";
    }

    // --- Suspended launch (guaranteed pre-injection) ----------------------------

    [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessW(
        string? appName, string? cmdLine, IntPtr procAttr, IntPtr threadAttr,
        bool inherit, uint flags, IntPtr env, string? dir,
        ref STARTUPINFOW si, out PROCESS_INFORMATION pi);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern uint ResumeThread(IntPtr hThread);

    private const uint CREATE_SUSPENDED = 0x00000004;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct STARTUPINFOW
    {
        public uint cb;
        public string? lpReserved, lpDesktop, lpTitle;
        public uint dwX, dwY, dwXSize, dwYSize, dwXCountChars, dwYCountChars;
        public uint dwFillAttribute, dwFlags;
        public ushort wShowWindow, cbReserved2;
        public IntPtr lpReserved2, hStdInput, hStdOutput, hStdError;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct PROCESS_INFORMATION
    {
        public IntPtr hProcess, hThread;
        public int dwProcessId, dwThreadId;
    }

    [DllImport("user32.dll")]
    private static extern IntPtr GetShellWindow();
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr hwnd, out int pid);
    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool DuplicateTokenEx(IntPtr token, uint access, IntPtr attrs,
        int impersonationLevel, int tokenType, out IntPtr newToken);
    [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
    private static extern bool CreateProcessWithTokenW(IntPtr token, uint logonFlags, string? appName,
        string? cmdLine, uint flags, IntPtr env, string? dir, ref STARTUPINFOW si, out PROCESS_INFORMATION pi);

    private const uint TokenDuplicate = 0x2;
    private const uint MaximumAllowed = 0x02000000;

    // GoOffline runs elevated; the target must not inherit that. Borrow the desktop shell's token.
    private static bool CreateSuspendedAsUser(string exePath, ref STARTUPINFOW si, out PROCESS_INFORMATION pi)
    {
        var dir = Path.GetDirectoryName(exePath);
        if (!Environment.IsPrivilegedProcess)
            return CreateProcessW(exePath, $"\"{exePath}\"", IntPtr.Zero, IntPtr.Zero,
                false, CREATE_SUSPENDED, IntPtr.Zero, dir, ref si, out pi);

        pi = default;
        GetWindowThreadProcessId(GetShellWindow(), out int shellPid);
        IntPtr proc = OpenProcess(ProcessQueryInformation, false, shellPid);
        if (proc == IntPtr.Zero) return false;
        IntPtr token = IntPtr.Zero, primary = IntPtr.Zero;
        try
        {
            return OpenProcessToken(proc, TokenDuplicate, out token)
                && DuplicateTokenEx(token, MaximumAllowed, IntPtr.Zero, 2, 1, out primary)
                && CreateProcessWithTokenW(primary, 0, exePath, $"\"{exePath}\"", CREATE_SUSPENDED,
                       IntPtr.Zero, dir, ref si, out pi);
        }
        finally
        {
            if (primary != IntPtr.Zero) CloseHandle(primary);
            if (token != IntPtr.Zero) CloseHandle(token);
            CloseHandle(proc);
        }
    }

    /// <summary>
    /// Start the exe in a suspended state, inject the hook DLL, then resume.
    /// The app begins executing with all hooks already in place — no race window.
    /// Returns the PID of the new process, or -1 on failure.
    /// </summary>
    public static (int pid, InjectResult result) LaunchInjected(string exePath)
    {
        var si = new STARTUPINFOW { cb = (uint)Marshal.SizeOf<STARTUPINFOW>() };

        if (!CreateSuspendedAsUser(exePath, ref si, out var pi))
            return (-1, InjectResult.Transient);

        try
        {
            var result = Inject(pi.dwProcessId);
            ResumeThread(pi.hThread);
            return (pi.dwProcessId, result);
        }
        catch
        {
            ResumeThread(pi.hThread);
            return (pi.dwProcessId, InjectResult.Transient);
        }
        finally
        {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
        }
    }

    /// <summary>Inject into every running instance of exePath. Caller renders Blurb() in the UI.</summary>
    public static InjectSummary InjectAll(string exePath) => InjectAll(new[] { exePath });

    public static InjectSummary InjectAll(IEnumerable<string> exePaths)
    {
        var wanted = new HashSet<string>(exePaths, StringComparer.OrdinalIgnoreCase);
        var pids = ProcessService.Snapshot()
            .Where(kv => wanted.Contains(kv.Value))
            .Select(kv => kv.Key).ToList();

        var s = new InjectSummary();
        foreach (var pid in pids)
        {
            switch (Inject(pid))
            {
                case InjectResult.Ok:
                case InjectResult.AlreadyHooked: s.Ok++; break;
                case InjectResult.Sandbox:       s.Sandbox++; break;
                case InjectResult.Protected:     s.Protected_++; break;
                case InjectResult.HookDllMissing: s.Missing++; break;
                default:                         s.Transient++; break;
            }
        }
        return s;
    }
}
