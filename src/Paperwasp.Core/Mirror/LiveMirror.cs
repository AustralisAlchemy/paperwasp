using System.Globalization;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Mirror;

public sealed record LiveMirrorResult(int PagesWritten, long AssetsOk, long AssetsMissing, long AssetsFailed, long Bytes, string Dir, string? StopReason);

/// <summary>
/// Builds and updates the offline mirror incrementally alongside a crawl or sync:
/// 1. During a run (on each 500-page CatchUp): scans newly stored pages, copies newly stored avatars, and rewrites
///    only new/changed HTML pages (zero extra HTTP requests; theme CSS/smileys are fetched once on first catch-up
///    using 1 polite connection so live pages render styled right away).
/// 2. After a run finishes its page fetches: politely downloads any pending theme files and newly discovered
///    attachments (never in parallel with the crawl's Fetcher), then refreshes HTML links for any new assets.
/// </summary>
public sealed class LiveMirror(RunContext ctx, HostOptions host)
{
    private bool _themeChecked;

    public string Dir => DirFor(ctx.Config);

    public static string DirFor(AppConfig cfg) =>
        cfg.Mirror.Dir.Length > 0 ? cfg.Mirror.Dir : Path.Combine(cfg.Paths.DataDir, "mirror");

    /// <summary>Incremental offline HTML update (called right after ctx.CatchUp every 500 pages). Fetches theme CSS/smileys once if missing.</summary>
    public void OnCatchUp()
    {
        var cfg = ctx.Config;
        using var store = new MirrorStore(Dir);
        var allow = new MirrorAllowlist(cfg, MirrorBuilder.KnownAttachments(ctx.Archive.Connection));
        var builder = new MirrorBuilder(cfg, ctx.Raw, ctx.Archive.Connection, store, allow);
        var pages = builder.Pages();
        if (pages.Count == 0) return;

        builder.Scan(pages, cfg.Mirror.Attachments, incremental: true);
        var themeFetched = 0;
        if (!_themeChecked)
        {
            _themeChecked = true;
            themeFetched = FetchTheme(store, allow, builder, ctx.Fetcher.Cancel);
        }
        var madeAt = ctx.Clock.UtcNow.ToString("d MMMM yyyy", CultureInfo.InvariantCulture);
        var (written, _) = builder.WriteAll(pages, madeAt, onlyChanged: themeFetched == 0);
        if (written > 0 || themeFetched > 0)
            ctx.Log.Info($"live mirror: +{written:N0} page(s) updated{(themeFetched > 0 ? $", {themeFetched:N0} theme file(s) fetched" : "")} in {Dir}");
    }

    /// <summary>After the crawl/sync finishes: politely downloads pending theme files and newly discovered attachments, then updates HTML pages.</summary>
    public LiveMirrorResult Finish(bool downloadAssets, Action<AssetOutcome, double>? onAsset = null, CancellationToken cancel = default)
    {
        var cfg = ctx.Config;
        using var store = new MirrorStore(Dir);
        var allow = new MirrorAllowlist(cfg, MirrorBuilder.KnownAttachments(ctx.Archive.Connection));
        var builder = new MirrorBuilder(cfg, ctx.Raw, ctx.Archive.Connection, store, allow);
        var pages = builder.Pages();
        if (pages.Count == 0) return new(0, 0, 0, 0, 0, Dir, null);

        builder.Scan(pages, cfg.Mirror.Attachments, incremental: true);
        long ok = 0, missing = 0, failed = 0, bytes = 0;
        string? stopReason = null;

        if (downloadAssets)
        {
            using var fetcher = AssetFetcher.Open(cfg, allow, ctx.Jar, ctx.Log, ctx.Clock, host.Rng, host.Handler);
            fetcher.Cancel = cancel;
            void Batch(List<MirrorAsset> list, string what)
            {
                if (list.Count == 0) return;
                ctx.Log.Info($"live mirror: downloading {list.Count:N0} {what}");
                var jobs = list.Select(x => new AssetJob(x.Url, Path.Combine(Dir, x.LocalPath.Replace('/', Path.DirectorySeparatorChar)), x.Kind, x.Why ?? "")).ToList();
                fetcher.Run(jobs, r =>
                {
                    store.Record(r);
                    if (r.Status == "ok") ok++; else if (r.Status == "missing") missing++; else failed++;
                    onAsset?.Invoke(r, fetcher.Multiplier);
                });
            }
            try
            {
                Batch(store.Assets("status = 'pending' AND kind NOT IN ('attachment', 'js')"), "theme files, smileys and avatars");
                builder.ScanCss();
                Batch(store.Assets("status = 'pending' AND kind NOT IN ('attachment', 'js')"), "files the stylesheets use");
                if (cfg.Mirror.Attachments)
                {
                    var att = store.Assets("status = 'pending' AND kind = 'attachment'");
                    if (att.Count > 0) Batch(att, "new attachment(s)");
                }
            }
            catch (OperationCanceledException) { stopReason = "stopped by the user"; }
            catch (StopRun e) { stopReason = e.Message; }
            bytes = fetcher.BytesReceived;
        }

        var madeAt = ctx.Clock.UtcNow.ToString("d MMMM yyyy", CultureInfo.InvariantCulture);
        // Full rewrite when new assets arrived (so links to new attachments/theme resolve locally); incremental otherwise.
        var (written, _) = builder.WriteAll(pages, madeAt, onlyChanged: ok == 0);
        if (written > 0 || ok > 0)
            ctx.Log.Info(string.Create(CultureInfo.InvariantCulture,
                $"live mirror: {written:N0} page(s) written, {ok:N0} asset(s) downloaded ({bytes / 1048576.0:0.0} MB) in {Dir}"));
        return new(written, ok, missing, failed, bytes, Dir, stopReason);
    }

    private int FetchTheme(MirrorStore store, MirrorAllowlist allow, MirrorBuilder builder, CancellationToken cancel)
    {
        var theme = store.Assets("status = 'pending' AND kind NOT IN ('attachment', 'js')");
        if (theme.Count == 0) return 0;
        var fetched = 0;
        // Single connection while crawler is between batches so we never double-hit the forum.
        using var fetcher = AssetFetcher.Open(ctx.Config, allow, ctx.Jar, ctx.Log, ctx.Clock, host.Rng, host.Handler, connections: 1);
        fetcher.Cancel = cancel;
        void RunBatch(List<MirrorAsset> list)
        {
            if (list.Count == 0) return;
            var jobs = list.Select(x => new AssetJob(x.Url, Path.Combine(Dir, x.LocalPath.Replace('/', Path.DirectorySeparatorChar)), x.Kind, x.Why ?? "")).ToList();
            fetcher.Run(jobs, r =>
            {
                store.Record(r);
                if (r.Status == "ok") fetched++;
            });
        }
        try
        {
            ctx.Log.Info($"live mirror: fetching {theme.Count:N0} theme/smiley file(s) once so live pages render styled");
            RunBatch(theme);
            if (builder.ScanCss() > 0) RunBatch(store.Assets("status = 'pending' AND kind NOT IN ('attachment', 'js')"));
        }
        catch (OperationCanceledException) { }
        catch (StopRun e) { ctx.Log.Warn($"live mirror theme fetch paused: {e.Message}"); }
        return fetched;
    }
}
