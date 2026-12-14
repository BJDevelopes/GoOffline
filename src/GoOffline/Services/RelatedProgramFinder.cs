using System.Diagnostics;
using System.IO;
using System.Net;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace GoOffline.Services;

public record RelatedProgram(string Path, string Reason);

/// <summary>
/// Finds programs that work on an app's behalf but aren't its children — licensing
/// services and background agents. A candidate (installed service or running process)
/// is related if it lives in the app's folder, has the same company name, or holds a
/// localhost connection with the app.
/// </summary>
public static class RelatedProgramFinder
{
    private static readonly Dictionary<string, string> CompanyCache = new(StringComparer.OrdinalIgnoreCase);

    // Talk to apps over localhost without being part of them.
    private static readonly string[] NeverRelated =
    {
        "chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "gooffline.exe",
        "msedgewebview2.exe", "conhost.exe",
    };

    public static List<RelatedProgram> Find(string appExe)
    {
        var processes = ProcessService.Snapshot();
        var appPids = processes.Where(kv => Same(kv.Value, appExe)).Select(kv => kv.Key).ToHashSet();

        var found = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var folder = Path.GetDirectoryName(appExe) + Path.DirectorySeparatorChar;
        var company = Company(appExe);

        foreach (var (path, isService) in ServiceImages().Select(p => (p, true))
                     .Concat(processes.Values.Select(p => (p, false))))
        {
            if (Same(path, appExe) || IsExcluded(path)) continue;
            var kind = isService ? "service" : "program";
            if (path.StartsWith(folder, StringComparison.OrdinalIgnoreCase))
                found.TryAdd(path, $"{kind} in the same folder");
            else if (company.Length > 0 && Company(path).Equals(company, StringComparison.OrdinalIgnoreCase))
                found.TryAdd(path, $"{kind} from {company}");
        }

        foreach (var pid in LoopbackPeers(appPids))
            if (processes.TryGetValue(pid, out var path) && !Same(path, appExe) && !IsExcluded(path))
                found.TryAdd(path, "talks to it over localhost");

        return found.Select(kv => new RelatedProgram(kv.Key, kv.Value)).ToList();
    }

    private static bool Same(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);

    // Windows components and Microsoft software are shared by everything — never drag them in.
    private static bool IsExcluded(string path)
    {
        var windows = Environment.GetFolderPath(Environment.SpecialFolder.Windows) + Path.DirectorySeparatorChar;
        return path.StartsWith(windows, StringComparison.OrdinalIgnoreCase)
            || NeverRelated.Contains(Path.GetFileName(path), StringComparer.OrdinalIgnoreCase)
            || Company(path).StartsWith("Microsoft", StringComparison.OrdinalIgnoreCase);
    }

    private static string Company(string path)
    {
        lock (CompanyCache)
        {
            if (CompanyCache.TryGetValue(path, out var cached)) return cached;
            string name = "";
            try { name = FileVersionInfo.GetVersionInfo(path).CompanyName?.Trim() ?? ""; }
            catch { /* unreadable or gone */ }
            return CompanyCache[path] = name;
        }
    }

    private static IEnumerable<string> ServiceImages()
    {
        using var root = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
        if (root == null) yield break;
        foreach (var name in root.GetSubKeyNames())
        {
            string? image = null;
            try
            {
                using var key = root.OpenSubKey(name);
                // 0x30 = Win32 own-process or shared-process service (not a driver).
                if (key?.GetValue("Type") is int type && (type & 0x30) != 0)
                    image = key.GetValue("ImagePath") as string;
            }
            catch { /* locked-down key */ }
            var exe = ExeFromCommandLine(image);
            if (exe != null && File.Exists(exe)) yield return exe;
        }
    }

    private static string? ExeFromCommandLine(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        command = Environment.ExpandEnvironmentVariables(command.Trim());
        if (command.StartsWith('"'))
        {
            int close = command.IndexOf('"', 1);
            return close > 0 ? command[1..close] : null;
        }
        int end = command.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        return end > 0 ? command[..(end + 4)] : null;
    }

    // --- localhost connections (IPv4) -------------------------------------------

    [DllImport("iphlpapi.dll")]
    private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool sort, int family, int tableClass, int reserved);

    /// <summary>PIDs on the other end of the given processes' localhost TCP connections.</summary>
    private static HashSet<int> LoopbackPeers(HashSet<int> appPids)
    {
        var peers = new HashSet<int>();
        if (appPids.Count == 0) return peers;

        int size = 0;
        GetExtendedTcpTable(IntPtr.Zero, ref size, false, 2, 5, 0);
        size += 4096;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (GetExtendedTcpTable(buf, ref size, false, 2, 5, 0) != 0) return peers;
            var rows = new List<(uint state, int local, int remote, bool loopback, int pid)>();
            int count = Marshal.ReadInt32(buf);
            for (int i = 0; i < count; i++)
            {
                var row = buf + 4 + i * 24; // state, localAddr, localPort, remoteAddr, remotePort, pid
                rows.Add(((uint)Marshal.ReadInt32(row), Port(Marshal.ReadInt32(row, 8)), Port(Marshal.ReadInt32(row, 16)),
                          (Marshal.ReadInt32(row, 12) & 0xFF) == 127, Marshal.ReadInt32(row, 20)));
            }
            const uint Established = 5;
            foreach (var mine in rows.Where(r => r.state == Established && r.loopback && appPids.Contains(r.pid)))
                foreach (var other in rows.Where(r => r.local == mine.remote && r.remote == mine.local))
                    if (!appPids.Contains(other.pid)) peers.Add(other.pid);
        }
        finally { Marshal.FreeHGlobal(buf); }
        return peers;
    }

    private static int Port(int raw) => (ushort)IPAddress.NetworkToHostOrder((short)raw);
}
