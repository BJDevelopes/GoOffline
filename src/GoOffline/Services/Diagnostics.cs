using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;

namespace GoOffline.Services;

/// <summary>
/// Collects what happened — hook results, hooked programs' network calls, exit codes —
/// for the "Save report" button. Everything stays in memory until the user saves it.
/// Hooks send their lines over a pipe, so privileged processes never write log files.
/// </summary>
public static class Diagnostics
{
    private const string PipeName = "GoOfflineLog";
    private const int MaxLines = 8000;

    private static readonly object Gate = new();
    private static readonly Queue<string> Lines = new();
    private static readonly HashSet<int> Watched = new();
    private static readonly Dictionary<int, InjectResult> HookResults = new();
    private static readonly List<Process> Alive = new(); // keeps Exited subscriptions alive
    private static bool _listening;

    public static void Note(string text)
    {
        lock (Gate)
        {
            Lines.Enqueue($"{DateTime.Now:HH:mm:ss.fff} {text}");
            while (Lines.Count > MaxLines) Lines.Dequeue();
        }
    }

    /// <summary>Record a hook attempt, once per process and outcome.</summary>
    public static void Hooked(int pid, InjectResult result)
    {
        lock (Gate)
        {
            if (HookResults.TryGetValue(pid, out var last) && last == result) return;
            HookResults[pid] = result;
        }
        Note($"hook {Describe(pid)}: {result}");
        Watch(pid);
    }

    /// <summary>Note the exit code when this process ends.</summary>
    public static void Watch(int pid)
    {
        lock (Gate) { if (!Watched.Add(pid)) return; }
        try
        {
            var p = Process.GetProcessById(pid);
            var name = Describe(pid);
            var seen = DateTime.Now;
            p.EnableRaisingEvents = true;
            p.Exited += (_, _) =>
            {
                string code;
                try { code = $"0x{p.ExitCode:X8}"; } catch { code = "unknown"; }
                Note($"EXITED {name}: code {code}, {(DateTime.Now - seen).TotalSeconds:0.0}s after first seen");
                lock (Gate) { Watched.Remove(pid); HookResults.Remove(pid); Alive.Remove(p); }
                p.Dispose();
            };
            lock (Gate) Alive.Add(p);
        }
        catch { /* already gone, or protected */ }
    }

    private static string Describe(int pid) =>
        $"[{pid}] {Path.GetFileName(ProcessService.GetImagePath(pid) ?? "?")}";

    // --- the pipe the hooks write to --------------------------------------------

    public static void Listen()
    {
        if (_listening) return;
        _listening = true;
        Accept();
    }

    private static void Accept()
    {
        // Hooked services run under various accounts, so any local process may send a line.
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize,
            AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User!,
            PipeAccessRights.FullControl, AccessControlType.Allow));

        var pipe = NamedPipeServerStreamAcl.Create(PipeName, PipeDirection.In,
            NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous, 8192, 0, security);
        _ = Read(pipe);
    }

    private static async Task Read(NamedPipeServerStream pipe)
    {
        try
        {
            await pipe.WaitForConnectionAsync().ConfigureAwait(false);
            Accept(); // next listener before reading this one

            var buffer = new byte[4096];
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            int total = 0, n;
            while (total < buffer.Length &&
                   (n = await pipe.ReadAsync(buffer.AsMemory(total), timeout.Token).ConfigureAwait(false)) > 0)
                total += n;

            // "<pid>|<message>"
            var parts = Encoding.UTF8.GetString(buffer, 0, total).TrimEnd('\r', '\n').Split('|', 2);
            if (parts.Length == 2 && int.TryParse(parts[0], out int pid))
            {
                Watch(pid);
                Note($"{Describe(pid)} {parts[1]}");
            }
        }
        catch { /* a broken client must not stop the listener */ }
        finally { pipe.Dispose(); }
    }

    // --- the report ---------------------------------------------------------------

    public static string Save(IEnumerable<string> programSummary)
    {
        var text = new StringBuilder();
        text.AppendLine($"GoOffline {Assembly.GetExecutingAssembly().GetName().Version?.ToString(3)} report, {DateTime.Now}");
        text.AppendLine($"{Environment.OSVersion.VersionString}, admin: {Environment.IsPrivilegedProcess}");
        text.AppendLine().AppendLine("== Programs ==");
        foreach (var line in programSummary) text.AppendLine(line);
        text.AppendLine().AppendLine("== What happened ==");
        lock (Gate) foreach (var line in Lines) text.AppendLine(line);
        text.AppendLine().AppendLine("== Windows crash records, last 24 hours ==");
        AppendCrashEvents(text);

        // DesktopDirectory follows OneDrive redirection. CreateNew never overwrites or follows a planted file.
        var path = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory),
                                $"GoOffline-report-{DateTime.Now:yyyyMMdd-HHmmss}.txt");
        using var file = new StreamWriter(new FileStream(path, FileMode.CreateNew));
        file.Write(text);
        return path;
    }

    private static void AppendCrashEvents(StringBuilder text)
    {
        try
        {
            using var log = new EventLog("Application");
            int found = 0;
            for (int i = log.Entries.Count - 1; i >= 0 && found < 10; i--)
            {
                var e = log.Entries[i];
                if (e.TimeGenerated < DateTime.Now.AddDays(-1)) break;
                if (e.Source is not ("Application Error" or ".NET Runtime" or "Application Hang")) continue;
                text.AppendLine($"{e.TimeGenerated} {e.Source}: {e.Message}");
                found++;
            }
            if (found == 0) text.AppendLine("(none)");
        }
        catch (Exception ex) { text.AppendLine($"(could not read: {ex.Message})"); }
    }
}
