using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32.SafeHandles;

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
    private static readonly HashSet<int> Expected = new();
    private static bool _listening;

    /// <summary>A process we are about to hook; lines from anything else are ignored.</summary>
    public static void Expect(int pid) { lock (Gate) Expected.Add(pid); }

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
        Note($"hook {Describe(pid)}{Lineage(pid)}: {result}");
        Watch(pid);
    }

    /// <summary>Who spawned this process, and how long it ran before we hooked it — a long
    /// "alive" time means it could have fired its first network call before being caught.</summary>
    private static string Lineage(int pid)
    {
        try
        {
            string parent = ProcessService.ParentMap().TryGetValue(pid, out var pp)
                ? $"child of {Describe(pp)}" : "no parent";
            string age = "";
            try { age = $", alive {(DateTime.Now - Process.GetProcessById(pid).StartTime).TotalMilliseconds:0}ms"; }
            catch { /* exited or protected */ }
            return $" ({parent}{age})";
        }
        catch { return ""; }
    }

    /// <summary>Note the exit code when this process ends.</summary>
    public static void Watch(int pid)
    {
        lock (Gate) { if (Watched.Contains(pid)) return; }
        try
        {
            var p = Process.GetProcessById(pid);
            lock (Gate) { if (!Watched.Add(pid)) { p.Dispose(); return; } }
            var name = Describe(pid);
            var seen = DateTime.Now;
            p.EnableRaisingEvents = true;
            p.Exited += (_, _) =>
            {
                string code;
                try { code = $"0x{p.ExitCode:X8}"; } catch { code = "unknown"; }
                Note($"EXITED {name}: code {code}, {(DateTime.Now - seen).TotalSeconds:0.0}s after first seen");
                lock (Gate) { Watched.Remove(pid); HookResults.Remove(pid); Expected.Remove(pid); Alive.Remove(p); }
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
        // Claiming the first instance fails if something else already owns the name.
        try { Accept(PipeOptions.FirstPipeInstance); _listening = true; }
        catch (Exception ex) { Note("call log unavailable, pipe name is taken: " + ex.Message); }
    }

    private static void Accept(PipeOptions extra = PipeOptions.None)
    {
        // Hooked services run under various accounts, so any local process may connect;
        // Read drops everything that isn't from a process we hooked.
        var security = new PipeSecurity();
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.WorldSid, null),
            PipeAccessRights.WriteData | PipeAccessRights.ReadAttributes | PipeAccessRights.Synchronize,
            AccessControlType.Allow));
        // When elevated, only administrators may add instances or change these rules.
        var owner = Environment.IsPrivilegedProcess
            ? new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)
            : WindowsIdentity.GetCurrent().User!;
        security.SetOwner(owner);
        security.AddAccessRule(new PipeAccessRule(owner, PipeAccessRights.FullControl, AccessControlType.Allow));

        var pipe = NamedPipeServerStreamAcl.Create(PipeName, PipeDirection.In,
            NamedPipeServerStream.MaxAllowedServerInstances, PipeTransmissionMode.Byte,
            PipeOptions.Asynchronous | extra, 8192, 0, security);
        _ = Read(pipe);
    }

    private static async Task Read(NamedPipeServerStream pipe)
    {
        try
        {
            await pipe.WaitForConnectionAsync().ConfigureAwait(false);
            // next listener before reading this one
            try { Accept(); }
            catch (Exception ex) { _listening = false; Note("call log stopped: " + ex.Message); }

            // The kernel says who is connected; what the message claims is not trusted.
            if (!GetNamedPipeClientProcessId(pipe.SafePipeHandle, out uint client) || !IsOurs((int)client))
                return;
            int pid = (int)client;

            var buffer = new byte[4096];
            using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            int total = 0, n;
            while (total < buffer.Length &&
                   (n = await pipe.ReadAsync(buffer.AsMemory(total), timeout.Token).ConfigureAwait(false)) > 0)
                total += n;

            // "<pid>|<message>"
            var text = Encoding.UTF8.GetString(buffer, 0, total);
            var message = new string(text[(text.IndexOf('|') + 1)..].Where(c => !char.IsControl(c)).ToArray());
            Watch(pid);
            Note($"{Describe(pid)} {message}");
        }
        catch { /* a broken client must not stop the listener */ }
        finally { pipe.Dispose(); }
    }

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetNamedPipeClientProcessId(SafePipeHandle pipe, out uint pid);

    /// <summary>A process we hooked, or a child of one (the hooks pass themselves on).</summary>
    private static bool IsOurs(int pid)
    {
        var parents = ProcessService.ParentMap();
        lock (Gate)
        {
            for (int hops = 0; hops < 8; hops++)
            {
                if (Expected.Contains(pid)) return true;
                if (!parents.TryGetValue(pid, out pid)) break;
            }
            return false;
        }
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
