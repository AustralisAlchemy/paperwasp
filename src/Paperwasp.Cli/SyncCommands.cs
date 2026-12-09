using System.Globalization;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Extract;
using Paperwasp.Mirror;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sync;
using Paperwasp.Sys;

namespace Paperwasp.Cli;

/// <summary>paperwasp sync (brief §8.16, milestone 8) and paperwasp backup.</summary>
public static class SyncCommands
{
    public static int Sync(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host)
    {
        if (a.Option("--release-hold") is { } hold) return ReleaseHold(hold, cfg, o, err);
        if (!File.Exists(RunContext.ArchivePath(cfg)) || !File.Exists(RunContext.RawPath(cfg))) { err.WriteLine("No archive yet: run the crawls first."); return 1; }
        var boards = new List<long>();
        foreach (var b in a.Options.GetValueOrDefault("--board") ?? [])
        {
            if (!long.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out var id) || id <= 0) { err.WriteLine($"not a board id: {b}"); return 2; }
            boards.Add(id);
        }
        if (a.Flags.Contains("--full-walk") && a.Flags.Contains("--no-full-walk")) { err.WriteLine("use --full-walk or --no-full-walk, not both"); return 2; }
        var options = new SyncOptions
        {
            Boards = boards,
            FullWalk = a.Flags.Contains("--full-walk") ? true : a.Flags.Contains("--no-full-walk") ? false : null,
            RetryFailed = a.Flags.Contains("--retry-failed"),
            MaxPages = int.TryParse(a.Option("--max-pages"), CultureInfo.InvariantCulture, out var mp) ? mp : 0,
        };

        // the plan, offline: from the tables and the newest stored board index (the run checks the live one first)
        SyncPlan plan;
        using (var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg)))
        {
            if (SyncSession.NotReady(c) is { } why) { err.WriteLine("Not yet: " + why + "."); return 1; }
            using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
            if (BoardCrawl.LatestIndex(raw, cfg.Forum.MemberId) is not { } latest) { err.WriteLine("No stored board index yet."); return 1; }
            try
            {
                plan = SyncPlanner.Plan(c, cfg, latest.Index, $"from the board index stored {latest.Response.FetchedAt}; the run fetches a fresh one first",
                    host.Core.Clock?.UtcNow ?? DateTimeOffset.UtcNow, options);
            }
            catch (ArgumentException e) { err.WriteLine(e.Message); return 2; }
        }
        var (_, session, relogin, sessionLine) = NetCommands.SessionPlan(cfg, host);
        var urls = new ForumUrls(cfg.Forum.BaseUrl);
        var lines = SyncPlanner.Describe(plan, urls, cfg.Sync.MaxReverifyPages);
        lines.Insert(1, sessionLine + "  (also the first change check: board counts vs the archive)");
        if (options.MaxPages > 0) lines.Add($"  --max-pages {options.MaxPages}: stops after {options.MaxPages} pages");
        var useMirror = NetCommands.LiveMirrorOn(a, cfg);
        if (useMirror) lines.Add(NetCommands.LiveMirrorPlanLine(cfg));
        var likely = session + plan.Requests;
        if (options.MaxPages > 0) likely = Math.Min(likely, session + options.MaxPages);
        var max = likely + relogin;
        lines.Add($"About {PlanText.N(likely)} requests{(relogin > 0 ? $" ({PlanText.N(max)} if the saved session has expired)" : "")}, 3-5 s apart: about " +
                  $"{PlanText.Duration(likely, NetCommands.PerRequest(cfg))}, plus whatever the changed pages reveal (new pages of grown topics).");
        if (cfg.Sync.BackupAfter && !a.Flags.Contains("--no-backup")) lines.Add($"Afterwards: a backup into {cfg.Paths.BackupDir} (offline).");
        var text = string.Join("\n", lines);
        if (a.Flags.Contains("--dry-run"))
        {
            o.WriteLine(text);
            o.WriteLine("Dry run: nothing sent.");
            return 0;
        }
        if (!host.Gate(cfg).Confirm(text, max)) return 1;

        using var live = NetCommands.StartLive(host, o, cfg, "sync", (int)Math.Min(max, int.MaxValue));
        using var ctx = RunContext.Open(cfg, NetCommands.WithConsole(host, o, live), ["sync", .. a.Words.Skip(1), .. a.Flags]);
        var sync = new SyncSession(ctx, options);
        var mirror = useMirror ? new LiveMirror(ctx, host.Core) : null;
        var syncOpts = sync.Options();
        if (mirror is not null) syncOpts = syncOpts with { CatchUp = () => { sync.CatchUp(); mirror.OnCatchUp(); } };
        var (res, took) = NetCommands.Execute(ctx, host, "sync", syncOpts, sync.Start,
            new { boards, options.FullWalk, options.RetryFailed, options.MaxPages }, live);
        var summary = sync.Finish(res);
        NetCommands.FinishLiveMirror(mirror, res, host, o);
        o.WriteLine("Sync summary:");
        foreach (var l in summary.Lines()) o.WriteLine("  " + l);
        var code = NetCommands.Finish(res, o, took);
        if (res.Status == "completed" && cfg.Sync.BackupAfter && !a.Flags.Contains("--no-backup"))
            code = Math.Max(code, BackupNow(ctx.Raw, ctx.Archive, cfg, o, "after sync run " + res.RunId));
        if (res.Status != "completed") o.WriteLine("Run paperwasp sync again to continue where it stopped.");
        return code;
    }

    private static int BackupNow(RawStore raw, Archive archive, AppConfig cfg, TextWriter o, string why)
    {
        try
        {
            var (b, removed) = Backups.CreateAndPrune(raw, archive, cfg, DateTimeOffset.UtcNow, why);
            o.WriteLine(string.Create(CultureInfo.InvariantCulture, $"  ok   Backup: {b.Path} ({b.Bytes / 1048576.0:0} MB, quick_check ok)."));
            foreach (var g in removed) o.WriteLine($"       removed old backup {g}");
            return 0;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
        {
            o.WriteLine($"  FAIL Backup failed: {e.Message}");
            return 3;
        }
    }

    /// <summary>sync --release-hold RUN: the run's pages may mark posts missing again; the tables are rebuilt (offline).</summary>
    private static int ReleaseHold(string runText, AppConfig cfg, TextWriter o, TextWriter err)
    {
        if (!long.TryParse(runText, NumberStyles.None, CultureInfo.InvariantCulture, out var run)) { err.WriteLine($"not a run id: {runText}"); return 2; }
        if (!File.Exists(RunContext.ArchivePath(cfg))) { err.WriteLine("No archive yet."); return 1; }
        RunLock lk;
        try { lk = RunLock.Acquire(cfg.Paths.DataDir, [], ["sync", "--release-hold", runText]); }
        catch (RunLockHeld e) { err.WriteLine(e.Message); return 1; }
        using (lk)
        {
            using var archive = new Archive(RunContext.ArchivePath(cfg));
            using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
            if (!Extractor.Release(archive.Connection, run))
            {
                err.WriteLine($"Run {run} isn't held.");
                return 1;
            }
            o.WriteLine($"Released the hold on run {run}; rebuilding the tables (no requests)...");
            var st = new Extractor(cfg, archive, raw).Reparse();
            o.WriteLine($"  {st.Applied:N0} pages applied, {st.Failed:N0} failed.");
            foreach (var h in st.NewHolds) o.WriteLine($"  WARN held again: {h}");
            var events = archive.Connection.Long("SELECT count(*) FROM missing_events WHERE run_id = $r", ("$r", run));
            o.WriteLine($"  Run {run}'s pages now give {events:N0} missing event(s).");
            return st.NewHolds.Count == 0 ? 0 : 3;
        }
    }

    private static readonly HashSet<string> ValidDays = new(StringComparer.OrdinalIgnoreCase)
        { "Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday" };

    /// <summary>Inline PowerShell script for Task Scheduler (self-contained: no external schedule.ps1 or second exe needed).</summary>
    public static string ScheduleScript(string action, string exe, string configPath, string workDir, string day, string at, bool noWake, double timeLimitHours)
    {
        static string Q(string s) => "'" + s.Replace("'", "''", StringComparison.Ordinal) + "'";
        var minutes = Math.Max(10, (int)Math.Round(timeLimitHours * 60));
        return action switch
        {
            "show" => """
                $ErrorActionPreference = 'Stop'
                foreach ($Name in 'Paperwasp sync', 'Paperwasp check') {
                    $t = Get-ScheduledTask -TaskName $Name -ErrorAction SilentlyContinue
                    if ($null -eq $t) { Write-Output "  $Name`: not installed"; continue }
                    $i = $t | Get-ScheduledTaskInfo
                    $a = $t.Actions | Select-Object -First 1
                    Write-Output ("  {0}: {1}; next run {2}; last run {3} (result {4})" -f $Name, $t.State, $i.NextRunTime, $i.LastRunTime, $i.LastTaskResult)
                    Write-Output ("    runs {0} {1} in {2}" -f $a.Execute, $a.Arguments, $a.WorkingDirectory)
                }
                """,
            "remove" => """
                $ErrorActionPreference = 'Stop'
                foreach ($n in 'Paperwasp sync', 'Paperwasp check') {
                    if (Get-ScheduledTask -TaskName $n -ErrorAction SilentlyContinue) {
                        Unregister-ScheduledTask -TaskName $n -Confirm:$false
                        Write-Output "  removed $n"
                    } else { Write-Output "  $n was not installed" }
                }
                """,
            _ => string.Join("\n",
                "$ErrorActionPreference = 'Stop'",
                "$User = \"$env:USERDOMAIN\\$env:USERNAME\"",
                $"$Exe = {Q(exe)}",
                $"$Config = {Q(configPath)}",
                $"$WorkDir = {Q(workDir)}",
                $"$time = [datetime]::ParseExact({Q(at)}, 'HH:mm', [Globalization.CultureInfo]::InvariantCulture)",
                "$principal = New-ScheduledTaskPrincipal -UserId $User -LogonType Interactive -RunLevel Limited",
                $"$settings = @{{ StartWhenAvailable = $true; AllowStartIfOnBatteries = $true; DontStopIfGoingOnBatteries = $true; MultipleInstances = 'IgnoreNew'; Hidden = $true; ExecutionTimeLimit = (New-TimeSpan -Minutes {minutes}) }}",
                noWake ? "# WakeToRun disabled (--no-wake)" : "$settings.WakeToRun = $true",
                "$syncSettings = New-ScheduledTaskSettingsSet @settings",
                "$syncAction = New-ScheduledTaskAction -Execute $Exe -Argument \"--scheduled-sync --config `\"$Config`\"\" -WorkingDirectory $WorkDir",
                $"$trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek {day} -At $time",
                "Register-ScheduledTask -TaskName 'Paperwasp sync' -Action $syncAction -Trigger $trigger -Principal $principal -Settings $syncSettings -Description 'Paperwasp: weekly sync of the forum archive.' -Force | Out-Null",
                $"Write-Output \"  installed Paperwasp sync: every {day} at {at} (local time){(noWake ? "" : ", may wake the PC")}\"",
                "$checkSettings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -Hidden -ExecutionTimeLimit (New-TimeSpan -Minutes 10)",
                "$checkAction = New-ScheduledTaskAction -Execute $Exe -Argument \"--scheduled-sync --check --config `\"$Config`\"\" -WorkingDirectory $WorkDir",
                "$logon = New-ScheduledTaskTrigger -AtLogOn -User $User",
                "Register-ScheduledTask -TaskName 'Paperwasp check' -Action $checkAction -Trigger $logon -Principal $principal -Settings $checkSettings -Description 'Paperwasp: at logon, warns when no sync has succeeded for a while.' -Force | Out-Null",
                "Write-Output '  installed Paperwasp check: at logon'"),
        };
    }

    /// <summary>
    /// schedule install|remove|show [--day D] [--at HH:MM] [--no-wake] [--dry-run]: registers Task Scheduler tasks
    /// "Paperwasp sync" (weekly) and "Paperwasp check" (at logon) pointing directly at paperwasp.exe --scheduled-sync.
    /// </summary>
    public static int Schedule(Args a, string configPath, TextWriter o, TextWriter err)
    {
        var action = a.Words.ElementAtOrDefault(1);
        if (action is not ("install" or "remove" or "show"))
        {
            err.WriteLine("usage: paperwasp schedule install|remove|show [--day Sunday] [--at 10:00] [--no-wake] [--dry-run]");
            return 2;
        }
        if (!OperatingSystem.IsWindows()) { err.WriteLine("paperwasp schedule uses Windows Task Scheduler; on Linux use a systemd timer or cron running `paperwasp --scheduled-sync`."); return 2; }
        var config = Path.GetFullPath(configPath);
        var workDir = Path.GetDirectoryName(config)!;
        AppConfig cfg;
        try { cfg = AppConfig.Load(config); }
        catch (ConfigError e) { err.WriteLine(e.Message); return 2; }
        var day = a.Option("--day") ?? "Sunday";
        if (!ValidDays.Contains(day)) { err.WriteLine("--day must be Monday..Sunday"); return 2; }
        var at = a.Option("--at") ?? "10:00";
        if (!TimeOnly.TryParseExact(at, "HH:mm", CultureInfo.InvariantCulture, DateTimeStyles.None, out _))
        {
            err.WriteLine("--at must be HH:mm (24-hour local time)");
            return 2;
        }
        var exe = Environment.ProcessPath ?? Path.Combine(AppContext.BaseDirectory, "paperwasp.exe");
        var noWake = a.Flags.Contains("--no-wake");
        if (action == "install" && File.Exists(RunContext.ArchivePath(cfg)))
        {
            using var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg));
            if (SyncSession.NotReady(c) is { } why && !a.Flags.Contains("--force"))
            {
                err.WriteLine($"Not yet: {why}. Install the weekly task once the crawl is done (--force to install anyway).");
                return 1;
            }
        }
        var script = ScheduleScript(action, exe, config, workDir, day, at, noWake, cfg.Sync.TimeLimitHours);
        if (a.Flags.Contains("--dry-run"))
        {
            o.WriteLine(script);
            o.WriteLine("Dry run: nothing changed.");
            return 0;
        }
        var encoded = Convert.ToBase64String(System.Text.Encoding.Unicode.GetBytes(script));
        var psi = new System.Diagnostics.ProcessStartInfo("powershell.exe") { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true };
        foreach (var x in new[] { "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded }) psi.ArgumentList.Add(x);
        using var p = System.Diagnostics.Process.Start(psi)!;
        var stdout = p.StandardOutput.ReadToEnd();
        var stderr = p.StandardError.ReadToEnd();
        p.WaitForExit();
        o.Write(stdout);
        if (stderr.Length > 0) err.Write(stderr);
        if (p.ExitCode == 0 && action == "install")
            o.WriteLine("The sync runs only while you are logged in (it reads credentials from Credential Manager). Remove with: paperwasp schedule remove");
        return p.ExitCode == 0 ? 0 : 1;
    }

    /// <summary>backup [--list]: VACUUM INTO both stores now (offline), then prune; --list shows them.</summary>
    public static int Backup(Args a, AppConfig cfg, TextWriter o, TextWriter err)
    {
        if (a.Flags.Contains("--list"))
        {
            var all = Backups.List(cfg.Paths.BackupDir);
            if (all.Count == 0) { o.WriteLine($"No backups in {cfg.Paths.BackupDir}."); return 0; }
            var keep = Backups.Keep(all, cfg.Sync.KeepWeekly, cfg.Sync.KeepMonthly);
            foreach (var b in all)
                o.WriteLine(string.Create(CultureInfo.InvariantCulture,
                    $"  {b.CreatedUtc:yyyy-MM-dd HH:mm:ss}Z  {b.Bytes / 1048576.0,8:0} MB  {(b.Complete ? keep.Contains(b.Path) ? "kept" : "old" : "INCOMPLETE")}  {b.Path}"));
            return 0;
        }
        if (!File.Exists(RunContext.ArchivePath(cfg)) || !File.Exists(RunContext.RawPath(cfg))) { o.WriteLine("No data yet."); return 1; }
        RunLock lk;
        try { lk = RunLock.Acquire(cfg.Paths.DataDir, [], ["backup"]); }
        catch (RunLockHeld e) { err.WriteLine(e.Message); return 1; }
        using (lk)
        {
            using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
            using var archive = new Archive(RunContext.ArchivePath(cfg));
            o.WriteLine($"Backing up into {cfg.Paths.BackupDir} (no requests)...");
            return BackupNow(raw, archive, cfg, o, "paperwasp backup");
        }
    }
}
