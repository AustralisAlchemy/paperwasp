using System.Globalization;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Mirror;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Sync;

/// <summary>
/// The scheduled weekly sync (brief §8.19): the same sync as `paperwasp sync`, without the terminal gate (the Task
/// Scheduler task is the caller). Logs to &lt;data&gt;\logs\scheduled-&lt;date&gt;.txt and
/// shows a toast when the sync can't start, stops, fails, or the backup fails. `--check` (at logon) warns when no sync has
/// succeeded for stale_days.
/// </summary>
public static class ScheduledSync
{
    public const string Title = "Paperwasp sync";

    public static int Run(AppConfig cfg, HostOptions host, Func<string, string, bool> toast)
    {
        var clock = host.Clock ?? SystemClock.Instance;
        var log = new Log(new LogRedactor(new SecretRegistry()), clock).AddDailyFile(RunContext.LogDir(cfg), "scheduled");
        if (host.Sink is not null) log.AddSink(host.Sink);
        int Alert(string text, int code)
        {
            log.Warn(text);
            toast(Title, text);
            return code;
        }

        log.Info($"scheduled sync starting (data {cfg.Paths.DataDir})");
        if (!File.Exists(RunContext.ArchivePath(cfg)) || !File.Exists(RunContext.RawPath(cfg)))
            return Alert($"Sync not started: no archive in {cfg.Paths.DataDir}.", 1);
        using (var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg)))
            if (SyncSession.NotReady(c) is { } why) return Alert("Sync not started: " + why + ".", 1);

        RunContext ctx;
        try
        {
            ctx = RunContext.Open(cfg, new HostOptions
            {
                Handler = host.Handler, Credentials = host.Credentials, Clock = host.Clock, Rng = host.Rng, MinLevel = host.MinLevel,
                Sink = (lvl, msg) => log.Write(lvl, msg),
            }, ["scheduled-sync"]);
        }
        catch (RunLockHeld e) { return Alert("Sync skipped: " + e.Message, 1); }

        using (ctx)
        {
            var sync = new SyncSession(ctx, new SyncOptions());
            var mirror = cfg.Mirror.Live ? new LiveMirror(ctx, host) : null;
            var opts = sync.Options();
            if (mirror is not null) opts = opts with { CatchUp = () => { sync.CatchUp(); mirror.OnCatchUp(); } };
            RunResult r;
            try
            {
                using var runner = ctx.NewRunner();
                r = runner.Execute("sync", opts, new { scheduled = true }, sync.Start);
            }
            catch (Exception e) when (e is not OutOfMemoryException)
            {
                return Alert($"Sync failed: {e.GetType().Name}: {e.Message}. See {RunContext.LogDir(cfg)}.", 3);
            }
            var summary = sync.Finish(r);
            if (r.Status != "completed")
                return Alert($"Sync {r.Status}: {r.Reason ?? "no reason given"}. Run `paperwasp sync` to continue; details in the log.", 3);
            if (mirror is not null)
            {
                var mr = mirror.Finish(downloadAssets: true);
                if (mr.StopReason is not null) log.Warn($"live mirror stopped: {mr.StopReason}");
            }
            if (cfg.Sync.BackupAfter)
            {
                try
                {
                    var (b, removed) = Backups.CreateAndPrune(ctx.Raw, ctx.Archive, cfg, clock.UtcNow, $"after scheduled sync run {r.RunId}");
                    log.Info($"backup {b.Path} ({b.Bytes / 1048576.0:0} MB, quick_check ok); {removed.Count} old backup(s) removed");
                }
                catch (Exception e) when (e is IOException or UnauthorizedAccessException or Microsoft.Data.Sqlite.SqliteException)
                {
                    return Alert($"Sync done, but the backup failed: {e.Message}", 3);
                }
            }
            if (summary.FeedGaps.Count > 0) log.Warn($"{summary.FeedGaps.Count} recent post(s) from the feed aren't archived (see the summary)");
            log.Info($"scheduled sync completed: run {r.RunId}");
            return 0;
        }
    }

    /// <summary>At logon: a toast when no sync has succeeded for stale_days (once the topic crawl is done). 1 when stale.</summary>
    public static int Check(AppConfig cfg, DateTimeOffset now, Func<string, string, bool> toast)
    {
        if (!File.Exists(RunContext.ArchivePath(cfg))) return 0;
        using var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg));
        if (c.UserVersion() < Archive.ContentVersion) return 0;
        var last = SyncPlanner.State(c, "last_sync_ok");
        var since = last ?? c.Scalar("SELECT max(ended_at) FROM crawl_runs WHERE kind = 'crawl-topics' AND status = 'completed'") as string;
        if (since is null) return 0; // the full crawl isn't done: nothing to sync yet
        if (!DateTimeOffset.TryParse(since, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var at)) return 0;
        var days = (now - at).TotalDays;
        if (days < cfg.Sync.StaleDays) return 0;
        toast(Title, last is null
            ? $"No sync has run since the crawl finished {days:0} days ago. Is the weekly task installed? (paperwasp schedule show)"
            : $"No successful sync for {days:0} days (last {last}). Check the logs in {RunContext.LogDir(cfg)}.");
        return 1;
    }
}
