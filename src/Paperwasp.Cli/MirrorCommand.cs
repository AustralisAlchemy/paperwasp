using System.Globalization;
using Paperwasp.Cli.Menu;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Mirror;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Cli;

/// <summary>
/// paperwasp mirror [--dry-run] [--pages-only] [--connections N] [--gap A-B] [--no-attachments] (milestone 8b, brief §8.17):
/// a browsable offline copy of the forum built from the stored pages, plus the files they use and the attachments.
/// </summary>
public static class MirrorCommand
{
    public static string MirrorDir(AppConfig cfg) => cfg.Mirror.Dir.Length > 0 ? cfg.Mirror.Dir : Path.Combine(cfg.Paths.DataDir, "mirror");

    public static int Run(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host)
    {
        if (!File.Exists(RunContext.ArchivePath(cfg)) || !File.Exists(RunContext.RawPath(cfg))) { err.WriteLine("No archive yet: run the crawls first."); return 1; }
        var connections = cfg.Mirror.Connections;
        if (a.Option("--connections") is { } cs && (!int.TryParse(cs, NumberStyles.None, CultureInfo.InvariantCulture, out connections)
                                                   || connections is < 1 or > HardLimits.MirrorMaxConnections))
        {
            err.WriteLine($"--connections must be 1..{HardLimits.MirrorMaxConnections} (hard cap)");
            return 2;
        }
        double minGap = cfg.Mirror.MinGap, maxGap = cfg.Mirror.MaxGap;
        if (a.Option("--gap") is { } g)
        {
            var parts = g.Split('-');
            if (parts.Length != 2 || !double.TryParse(parts[0], NumberStyles.Float, CultureInfo.InvariantCulture, out minGap)
                || !double.TryParse(parts[1], NumberStyles.Float, CultureInfo.InvariantCulture, out maxGap) || maxGap < minGap)
            {
                err.WriteLine("--gap must look like 1-2 (seconds, min-max)");
                return 2;
            }
            if (minGap < HardLimits.MirrorGapFloor) { err.WriteLine($"--gap can't go below {HardLimits.MirrorGapFloor} s (hard floor)"); return 2; }
        }
        var pagesOnly = a.Flags.Contains("--pages-only");
        var attachments = cfg.Mirror.Attachments && !a.Flags.Contains("--no-attachments");
        var dir = MirrorDir(cfg);
        var clock = host.Core.Clock ?? SystemClock.Instance;

        RunLock lk;
        try { lk = RunLock.Acquire(cfg.Paths.DataDir, cfg.Paths.ForeignLocks, ["mirror"]); }
        catch (RunLockHeld e) { err.WriteLine(e.Message); return 1; }
        List<MirrorPage> pages;
        List<MirrorAsset> pending;
        long attachBytes;
        using (lk)
        using (var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg)))
        using (var archive = Db.OpenReadOnly(RunContext.ArchivePath(cfg)))
        using (var store = new MirrorStore(dir))
        {
            if (archive.UserVersion() < Archive.ContentVersion) { err.WriteLine("The archive has no content tables yet."); return 1; }
            var allow = new MirrorAllowlist(cfg, MirrorBuilder.KnownAttachments(archive));
            var b = new MirrorBuilder(cfg, raw, archive, store, allow);
            o.WriteLine($"Scanning the stored pages for the files they use (offline) into {dir} ...");
            var scanSw = System.Diagnostics.Stopwatch.StartNew();
            pages = b.Pages();
            b.Scan(pages, attachments, n => ColorConsole.Progress(o, "scanning", n, pages.Count, scanSw.Elapsed));
            ColorConsole.EndProgress();
            pending = store.Assets("status = 'pending'" + (attachments ? "" : " AND kind <> 'attachment'"));
            attachBytes = archive.Long($"""
                SELECT coalesce(sum(size_bytes), 0) FROM attachments WHERE attach_id IN
                ({string.Join(",", pending.Where(x => x.Kind == "attachment").Select(x => allow.AttachmentId(x.Url) ?? 0).Append(0))})
                """);
            var lines = new List<string> { $"mirror plan ({dir}):" };
            lines.Add($"  pages: {pages.Count:N0} stored pages (board index, listings, topic pages) rewritten for offline reading (no requests)");
            foreach (var (k, n) in store.Counts()) lines.Add($"  files {k}: {n:N0}");
            var byKind = pending.GroupBy(x => x.Kind).ToDictionary(x => x.Key, x => x.Count());
            if (pagesOnly) lines.Add("  --pages-only: nothing is downloaded; files not in the mirror show as links");
            else if (pending.Count == 0) lines.Add("  nothing to download");
            else
            {
                lines.Add($"  to download: {pending.Count:N0} file(s): " + string.Join(", ", byKind.Select(kv => $"{kv.Key} {kv.Value:N0}")));
                foreach (var s in pending.Where(x => x.Kind != "attachment").Take(3).Concat(pending.Where(x => x.Kind == "attachment").Take(2)))
                    lines.Add($"    e.g. GET {s.Url}");
                if (byKind.ContainsKey("attachment"))
                    lines.Add($"  attachments: about {attachBytes / 1048576.0:N0} MB; each download adds one to its download count on the forum (accepted, Py-D45)");
                lines.Add("  stylesheets are read for the fonts and images they use (a few more files)");
                lines.Add($"  {connections} connection(s), each {minGap:0.##}-{maxGap:0.##} s apart (hard caps: {HardLimits.MirrorMaxConnections} connections, {HardLimits.MirrorGapFloor} s); " +
                          "slows down with the server; stops on a block, a challenge, maintenance or a guest page");
                var session = byKind.ContainsKey("attachment") ? 1 : 0;
                var secs = pending.Count * ((minGap + maxGap) / 2 + 0.5) / connections;
                lines.Add($"About {pending.Count + session:N0} requests{(session > 0 ? " (with the session check; a login adds 4 if it expired)" : "")}: " +
                          $"about {PlanText.Duration(1, secs)} plus download time. Run again to continue after a stop.");
            }
            var text = string.Join("\n", lines);
            if (a.Flags.Contains("--dry-run"))
            {
                o.WriteLine(text);
                o.WriteLine("Dry run: nothing sent.");
                return 0;
            }
            if (pagesOnly || pending.Count == 0)
            {
                o.WriteLine(text);
                return Write(b, pages, o, clock, dir);
            }
            if (!host.Gate(cfg).Confirm(text, pending.Count + 5)) return 1;
        }
        return Download(a, cfg, o, err, host, dir, attachments, connections, minGap, maxGap, clock);
    }

    private static int Write(MirrorBuilder b, List<MirrorPage> pages, TextWriter o, IClock clock, string dir)
    {
        o.WriteLine("Writing the pages (offline)...");
        var sw = System.Diagnostics.Stopwatch.StartNew();
        var (written, same) = b.WriteAll(pages, clock.UtcNow.ToString("d MMMM yyyy", CultureInfo.InvariantCulture),
            n => ColorConsole.Progress(o, "writing", n, pages.Count, sw.Elapsed));
        ColorConsole.EndProgress();
        o.WriteLine($"  ok   {written:N0} page(s) written, {same:N0} unchanged. Open {Path.Combine(dir, "index.html")} in a browser.");
        return 0;
    }

    private sealed class MirrorControl(AssetFetcher fetcher, CancellationTokenSource cts) : IRunControl
    {
        private volatile bool _stop;
        public bool StopRequested => _stop;
        public bool PauseRequested => fetcher.PauseRequested;
        public bool IsPaused => fetcher.IsPaused;
        public void SetPaused(bool paused) => fetcher.SetPaused(paused);
        public void RequestStop() { _stop = true; fetcher.SetPaused(false); cts.Cancel(); }
    }

    private static int Download(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host, string dir, bool attachments, int connections,
        double minGap, double maxGap, IClock clock)
    {
        using var store = new MirrorStore(dir);
        var planned = store.Assets("status = 'pending'" + (attachments ? "" : " AND kind <> 'attachment'")).Count;
        using var live = NetCommands.StartLive(host, o, cfg, "mirror", planned);
        using var ctx = RunContext.Open(cfg, NetCommands.WithConsole(host, o, live), ["mirror"]);
        using var archive = Db.OpenReadOnly(RunContext.ArchivePath(cfg));
        var allow = new MirrorAllowlist(cfg, MirrorBuilder.KnownAttachments(archive));
        var builder = new MirrorBuilder(cfg, ctx.Raw, archive, store, allow);
        ctx.Archive.CloseAbandonedRuns();
        var runId = ctx.Archive.StartRun("mirror", new { connections, minGap, maxGap, attachments });
        ctx.Recorder.RunId = runId;
        var handler = host.Core.Handler?.Invoke() ?? AssetFetcher.CreateHandler(cfg.Http, connections);
        using var fetcher = new AssetFetcher(cfg, allow, handler, ctx.Jar, ctx.Log, ctx.Clock, host.Core.Rng, connections, minGap, maxGap);
        using var cts = new CancellationTokenSource();
        fetcher.Cancel = cts.Token;
        var control = new MirrorControl(fetcher, cts);
        live?.Attach(control);
        ConsoleCancelEventHandler? onCancel = null;
        if (host.HandleCtrlC)
        {
            onCancel = (_, e) => { e.Cancel = true; ctx.Log.Info("Ctrl+C: stopping after the files in flight"); control.RequestStop(); };
            Console.CancelKeyPress += onCancel;
        }
        string status = "completed", reason = "";
        long ok = 0, missing = 0, failed = 0, done = 0;
        try
        {
            using var awake = KeepAwake.Start();
            void Batch(List<MirrorAsset> list, string what)
            {
                if (list.Count == 0) return;
                ctx.Log.Info($"downloading {list.Count:N0} {what}");
                var jobs = list.Select(x => new AssetJob(x.Url, Path.Combine(dir, x.LocalPath.Replace('/', Path.DirectorySeparatorChar)), x.Kind, x.Why ?? "")).ToList();
                fetcher.Run(jobs, r =>
                {
                    store.Record(r);
                    done++;
                    if (r.Status == "ok") ok++; else if (r.Status == "missing") missing++; else failed++;
                    if (live is not null)
                    {
                        var cls = r.Status == "ok" ? RClass.Valid : r.Status == "missing" ? RClass.NotFound : RClass.Unexpected;
                        var req = Request.Avatar(r.Job.Url);
                        live.On(new FetchActivity(FetchPhase.Received, req, r.Job.Url, Result: new FetchResult
                        {
                            Request = req, Url = r.Job.Url, Method = "GET", Status = r.Http,
                            Headers = new Dictionary<string, string>(), Body = [],
                            Class = cls, Reason = r.Note ?? r.Status, FetchedAt = clock.UtcNow, Duration = r.Seconds,
                        }, BytesOverride: r.Bytes), fetcher.Multiplier);
                    }
                    else if (done % 50 == 0)
                        ctx.Log.Info(string.Create(CultureInfo.InvariantCulture, $"mirror: {done:N0} files ({ok:N0} ok, {missing:N0} missing, {failed:N0} failed), {fetcher.BytesReceived / 1048576.0:0.0} MB"));
                });
            }
            Batch(store.Assets("status = 'pending' AND kind NOT IN ('attachment', 'js')"), "theme files, smileys and avatars");
            var addedCss = builder.ScanCss();
            if (live is not null && addedCss > 0) live.Model.Planned += addedCss;
            Batch(store.Assets("status = 'pending' AND kind NOT IN ('attachment', 'js')"), "files the stylesheets use");
            if (attachments)
            {
                var att = store.Assets("status = 'pending' AND kind = 'attachment'");
                if (att.Count > 0)
                {
                    ctx.Fetcher.LoadRobots();
                    ctx.Login.Ensure(); // attachments need the member's session (1 request, a login if it expired)
                    Batch(att, "attachments");
                }
            }
        }
        catch (OperationCanceledException) { status = "interrupted"; reason = "stopped by the user"; }
        catch (StopRun e) { status = "stopped"; reason = e.Message; }
        finally
        {
            if (onCancel is not null) Console.CancelKeyPress -= onCancel;
            live?.Finish(status);
            ctx.Archive.EndRun(runId, status, reason.Length == 0 ? null : reason,
                new { mirror_requests = fetcher.Requests, bytes = fetcher.BytesReceived, ok, missing, failed });
        }
        o.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"  {(status == "completed" ? "ok  " : "WARN")} Mirror run {runId} {status}{(reason.Length > 0 ? $" ({reason})" : "")}: {fetcher.Requests:N0} request(s), " +
            $"{fetcher.BytesReceived / 1048576.0:0.0} MB; {ok:N0} file(s) ok, {missing:N0} missing, {failed:N0} failed."));
        Write(builder, builder.Pages(), o, clock, dir);
        if (status != "completed") o.WriteLine("Run paperwasp mirror again to continue.");
        return status == "completed" ? 0 : status == "interrupted" ? 130 : 3;
    }
}
