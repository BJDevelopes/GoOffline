using System.Collections.ObjectModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Interop;
using System.Windows.Threading;
using GoOffline.Models;
using GoOffline.Services;
using Microsoft.Win32;

namespace GoOffline;

public partial class MainWindow : Window
{
    [DllImport("dwmapi.dll")]
    private static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int value, int size);

    private readonly ObservableCollection<AppEntry> _apps = new();
    private readonly DispatcherTimer _timer = new() { Interval = TimeSpan.FromMilliseconds(500) };
    private bool _refreshing;
    private int _tick;

    public MainWindow()
    {
        InitializeComponent();
        AppList.ItemsSource = _apps;
        _apps.CollectionChanged += (_, _) => EmptyHint.Visibility = _apps.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        // WFP filters are session-scoped — nothing is blocked on startup.
        // Load the saved app list; users flip the switch to go offline.
        var stored = AppStore.Load();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var s in stored)
        {
            if (seen.Add(s.Path))
                _apps.Add(new AppEntry(s.Path) { HardMode = s.HardMode });
        }
        EmptyHint.Visibility = _apps.Count == 0 ? Visibility.Visible : Visibility.Collapsed;

        InjectionService.LockHookDlls();
        Diagnostics.Listen();
        // Lets hooks reach licensing services running as SYSTEM.
        try { System.Diagnostics.Process.EnterDebugMode(); } catch { /* not elevated */ }
        Closed += (_, _) => Release(_apps.SelectMany(a => a.ExtraBlocked));

        _timer.Tick += async (_, _) => await RefreshRunningAsync();
        _timer.Start();
        _ = RefreshRunningAsync();
        _ = CheckForUpdateAsync();
    }

    // ---- auto-update -----------------------------------------------------------

    private ReleaseInfo? _pendingUpdate;

    private async Task CheckForUpdateAsync()
    {
        var r = await UpdateService.CheckAsync();
        if (r == null) return;
        _pendingUpdate = r;
        UpdateTitle.Text = $"GoOffline {r.Tag} is available";
        UpdateSubtitle.Text = r.Size > 0
            ? $"You're on v{UpdateService.CurrentVersion}. Update is {r.Size / (1024.0 * 1024.0):0.0} MB."
            : $"You're on v{UpdateService.CurrentVersion}.";
        UpdateBanner.Visibility = Visibility.Visible;
    }

    private void UpdateDismiss_Click(object sender, RoutedEventArgs e)
    {
        UpdateBanner.Visibility = Visibility.Collapsed;
        _pendingUpdate = null;
    }

    private async void UpdateInstall_Click(object sender, RoutedEventArgs e)
    {
        if (_pendingUpdate == null) return;
        var r = _pendingUpdate;
        UpdateTitle.Text = $"Downloading GoOffline {r.Tag}…";
        UpdateSubtitle.Text = "0%";
        var progress = new Progress<double>(p =>
            UpdateSubtitle.Text = $"{p * 100:0}% — GoOffline will restart when done.");
        try
        {
            await UpdateService.InstallAsync(r, progress);
            // InstallAsync shuts the app down after launching the swap script.
        }
        catch (Exception ex)
        {
            UpdateTitle.Text = "Update failed";
            UpdateSubtitle.Text = ex.Message;
        }
    }

    private void Window_SourceInitialized(object? sender, EventArgs e)
    {
        int on = 1; // dark title bar
        DwmSetWindowAttribute(new WindowInteropHelper(this).Handle, 20, ref on, sizeof(int));
    }

    private void SetStatus(string text) => StatusText.Text = text;

    private void Save() => AppStore.Save(_apps.Select(a =>
        new StoredApp(a.Path, a.HardMode, a.ExtraBlocked.Count == 0 ? null : new List<string>(a.ExtraBlocked))));

    // ---- adding ----------------------------------------------------------------

    private void Add_Click(object sender, RoutedEventArgs e)
    {
        var picker = new PickerWindow { Owner = this };
        if (picker.ShowDialog() == true && !string.IsNullOrEmpty(picker.SelectedPath))
            AddPath(picker.SelectedPath);
    }

    private void Window_Drop(object sender, DragEventArgs e)
    {
        if (e.Data.GetData(DataFormats.FileDrop) is string[] files)
            foreach (var f in files) AddPath(f);
    }

    private void AddPath(string path)
    {
        if (path.EndsWith(".lnk", StringComparison.OrdinalIgnoreCase))
        {
            SetStatus("Shortcuts aren't supported — pick the program's .exe itself.");
            return;
        }
        if (!path.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) || !File.Exists(path))
        {
            SetStatus("Only .exe files can be added.");
            return;
        }
        path = Path.GetFullPath(path);
        if (_apps.Any(a => a.Path.Equals(path, StringComparison.OrdinalIgnoreCase))) return;
        _apps.Add(new AppEntry(path));
        Save();
        SetStatus($"Added {Path.GetFileName(path)}");
    }

    // ---- toggling --------------------------------------------------------------

    private void Toggle_Click(object sender, RoutedEventArgs e)
    {
        var btn = (ToggleButton)sender;
        var app = (AppEntry)btn.DataContext;
        bool goOffline = btn.IsChecked == true;
        try
        {
            if (goOffline)
            {
                // WFP kernel-level block + DLL injection so the app sees airplane-mode errors.
                Diagnostics.Note($"switched offline: {app.Path}");
                var blocked = UniversalBlockService.BlockAll(app.Path);
                int helpers = blocked.Count - 1;
                var related = BlockRelated(app.Path, blocked);
                app.ExtraBlocked = blocked;
                app.IsOffline = true;
                int cut = 0;
                foreach (var p in blocked) cut += CutConnections(p);
                var hookResult = ApplyHardMode(app);
                string helperBlurb = helpers > 0 ? $", {helpers} helper .exe(s)" : "";
                SetStatus($"{app.Name} is offline" + helperBlurb +
                    (related.Count > 0 ? $", also {Names(related)}" : "") +
                    (cut > 0 ? $" — dropped {cut} connection(s)" : "") + hookResult + ".");

                var stray = FindStrayCopies(app.Path);
                if (stray.Count > 0)
                    SetStatus($"Heads up: another copy of {app.Name} is running from {stray[0]} " +
                              "— add that .exe too (Add program → Browse) to block it.");
                Save();
            }
            else
            {
                GoOnline(app);
                SetStatus($"{app.Name} is back online.");
                Save();
            }
        }
        catch (Exception ex)
        {
            btn.IsChecked = app.IsOffline; // snap back to reality
            SetStatus("Failed: " + ex.Message);
        }
    }

    private void StartOffline_Click(object sender, RoutedEventArgs e)
    {
        var app = (AppEntry)((Button)sender).DataContext;
        if (!app.IsOffline) return;

        try
        {
            var (pid, result) = InjectionService.LaunchInjected(app.Path);
            if (pid < 0)
            {
                SetStatus($"Couldn't start {app.Name}.");
                return;
            }
            string blurb = result == InjectResult.Ok
                ? $"{app.Name} started in airplane mode."
                : $"{app.Name} started (PID {pid}), hook: {result}.";
            SetStatus(blurb);
        }
        catch (Exception ex) { SetStatus("Failed: " + ex.Message); }
    }

    /// <summary>Unblock and unhook an app, keeping anything another offline app still needs.</summary>
    private void GoOnline(AppEntry app)
    {
        Diagnostics.Note($"switched online: {app.Path}");
        var stillNeeded = _apps.Where(a => a != app && a.IsOffline)
            .SelectMany(a => a.ExtraBlocked.Append(a.Path))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var toClear = app.ExtraBlocked.Append(app.Path).Where(p => !stillNeeded.Contains(p)).ToList();
        UniversalBlockService.UnblockAll(toClear);
        Release(toClear);
        app.ExtraBlocked = new();
        app.IsOffline = false;
    }

    private static void Release(IEnumerable<string> paths)
    {
        var set = paths.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var (pid, path) in ProcessService.Snapshot())
            if (set.Contains(path)) InjectionService.SetOnline(pid, true);
    }

    /// <summary>Block related services/helpers not already in the list, adding them to it.</summary>
    private static List<RelatedProgram> BlockRelated(string appPath, List<string> blocked)
    {
        var added = new List<RelatedProgram>();
        foreach (var r in RelatedProgramFinder.Find(appPath))
        {
            if (blocked.Contains(r.Path, StringComparer.OrdinalIgnoreCase)) continue;
            try { WfpService.Block(r.Path); } catch { continue; }
            blocked.Add(r.Path);
            added.Add(r);
            Diagnostics.Note($"also offline: {r.Path} ({r.Reason})");
        }
        return added;
    }

    private static string Names(List<RelatedProgram> related) =>
        string.Join(", ", related.Select(r => $"{Path.GetFileName(r.Path)} ({r.Reason})"));

    private static string ApplyHardMode(AppEntry app)
    {
        var s = InjectionService.InjectAll(app.ExtraBlocked.Append(app.Path));
        var blurb = s.Blurb;
        return string.IsNullOrEmpty(blurb) ? "" : ", " + blurb;
    }

    private static int CutConnections(string exePath)
    {
        var pids = ProcessService.Snapshot()
            .Where(kv => kv.Value.Equals(exePath, StringComparison.OrdinalIgnoreCase))
            .Select(kv => kv.Key).ToList();
        return ProcessService.ResetConnections(pids);
    }

    /// <summary>Descendants of each offline app's live processes whose paths aren't blocked yet.</summary>
    private List<(AppEntry app, string path)> DiscoverNewChildren()
    {
        var results = new List<(AppEntry, string)>();
        var snapshot = ProcessService.Snapshot();
        foreach (var app in _apps.Where(a => a.IsOffline))
        {
            var rootPids = snapshot
                .Where(kv => kv.Value.Equals(app.Path, StringComparison.OrdinalIgnoreCase))
                .Select(kv => kv.Key).ToList();
            if (rootPids.Count == 0) continue;
            foreach (var path in UniversalBlockService.DescendantsOf(rootPids).Values.Distinct(StringComparer.OrdinalIgnoreCase))
            {
                if (app.ExtraBlocked.Contains(path, StringComparer.OrdinalIgnoreCase)) continue;
                if (UniversalBlockService.IsInfrastructure(path, app.Path)) continue;
                results.Add((app, path));
            }
        }
        return results;
    }

    /// <summary>Paths of running processes with the same exe name but a different location.</summary>
    private static List<string> FindStrayCopies(string exePath)
    {
        var name = System.IO.Path.GetFileName(exePath);
        return ProcessService.Snapshot().Values
            .Where(p => System.IO.Path.GetFileName(p).Equals(name, StringComparison.OrdinalIgnoreCase)
                     && !p.Equals(exePath, StringComparison.OrdinalIgnoreCase))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    private void Remove_Click(object sender, RoutedEventArgs e)
    {
        var app = (AppEntry)((Button)sender).DataContext;
        try
        {
            GoOnline(app);
        }
        catch (Exception ex) { SetStatus("Failed: " + ex.Message); return; }
        _apps.Remove(app);
        Save();
    }

    private void SaveReport_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            var programs = _apps.SelectMany(a => a.ExtraBlocked
                .Where(p => !p.Equals(a.Path, StringComparison.OrdinalIgnoreCase))
                .Select(p => "    also blocked: " + p)
                .Prepend($"{a.Path} (offline: {a.IsOffline}, running: {a.IsRunning})"));
            var path = Diagnostics.Save(programs);
            SetStatus("Report saved to your desktop.");
            MessageBox.Show(this, "Report saved:\n\n" + path, "GoOffline");
        }
        catch (Exception ex) { SetStatus("Couldn't save the report: " + ex.Message); }
    }

    private void RestoreAll_Click(object sender, RoutedEventArgs e)
    {
        try
        {
            WfpService.UnblockAll();
            Release(_apps.SelectMany(a => a.ExtraBlocked.Append(a.Path)));
            foreach (var a in _apps) { a.IsOffline = false; a.ExtraBlocked = new(); }
            Save();
            SetStatus("Everything is back online.");
        }
        catch (Exception ex) { SetStatus("Failed: " + ex.Message); }
    }

    // ---- live status -----------------------------------------------------------

    private async Task RefreshRunningAsync()
    {
        if (_refreshing) return;
        _refreshing = true;
        try
        {
            var offline = _apps.Where(a => a.IsOffline).Select(a => a.Path).ToList();
            var running = await Task.Run(() =>
            {
                var set = new HashSet<string>(ProcessService.Snapshot().Values, StringComparer.OrdinalIgnoreCase);
                // Belt and braces: re-cut anything offline that's running (new processes, stubborn sockets).
                foreach (var p in offline.Where(set.Contains)) CutConnections(p);
                return set;
            });
            foreach (var a in _apps) a.IsRunning = running.Contains(a.Path);
            // Re-inject hooks into newly-spawned processes of offline apps.
            var hookPaths = _apps.Where(a => a.IsOffline)
                .SelectMany(a => a.ExtraBlocked.Append(a.Path)).ToList();
            if (hookPaths.Count > 0)
                await Task.Run(() => InjectionService.InjectAll(hookPaths));

            // Localhost helpers only show up once the app is talking to them; look every few seconds.
            if (++_tick % 10 == 0)
            {
                foreach (var app in _apps.Where(a => a.IsOffline && a.IsRunning).ToList())
                {
                    var known = app.ExtraBlocked.ToList();
                    var related = await Task.Run(() => BlockRelated(app.Path, known));
                    if (related.Count == 0 || !app.IsOffline) continue;
                    app.ExtraBlocked = known;
                    SetStatus($"{app.Name}: also offline now — {Names(related)}.");
                    Save();
                }
            }

            // Catch new descendants spawned since the switch was flipped: if the main exe
            // is running and spawned a child whose path we haven't blocked yet, block it now.
            var discovered = await Task.Run(() => DiscoverNewChildren());
            if (discovered.Count > 0)
            {
                foreach (var (app, newPath) in discovered)
                {
                    try
                    {
                        WfpService.Block(newPath);
                        if (!app.ExtraBlocked.Contains(newPath, StringComparer.OrdinalIgnoreCase))
                            app.ExtraBlocked.Add(newPath);
                    }
                    catch { /* best effort */ }
                }
                Save();
            }

            // Quietly watch for stray copies of blocked apps running from unexpected paths.
            // Only mention them when the status bar is otherwise idle, so we don't nag.
            if (string.IsNullOrEmpty(StatusText.Text) || StatusText.Text.StartsWith("Heads up"))
            {
                var strays = _apps.Where(a => a.IsOffline)
                    .Select(a => (app: a, extras: FindStrayCopies(a.Path)))
                    .Where(x => x.extras.Count > 0)
                    .ToList();
                SetStatus(strays.Count == 0 ? "" :
                    $"Heads up: another copy of {strays[0].app.Name} is running from {strays[0].extras[0]}.");
            }
        }
        catch { /* transient; try again next tick */ }
        finally { _refreshing = false; }
    }
}
