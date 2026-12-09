using System.Globalization;
using Paperwasp.Config;
using Paperwasp.Cli.Menu;
using Paperwasp.Crawl;
using Paperwasp.Mirror;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Cli;

/// <summary>What the CLI runs against: the real world by default, fakes in tests.</summary>
public sealed class Host
{
    public HostOptions Core { get; init; } = new();
    public Func<AppConfig, Gate> Gate { get; init; } = cfg => Sys.Gate.ForConsole(cfg.Safety.StandingPermission);
    public bool HandleCtrlC { get; init; } = true;
    /// <summary>Called with the runner once it exists (tests use it to simulate Ctrl+C).</summary>
    public Action<Runner>? OnRunner { get; init; }
    /// <summary>Whether networked runs draw the live panel (a real colour console only).</summary>
    public Func<bool> LiveView { get; init; } = () => LiveConsole.Available;
    /// <summary>Reads one typed line (a folder asked for by set-data-dir/copy-data); null when there is no input.</summary>
    public Func<string?> ReadLine { get; init; } = () => Console.IsInputRedirected ? null : Console.ReadLine();

    public static readonly Host Default = new();
}

/// <summary>Networked commands (login-test, recon) and the offline status/raw commands.</summary>
public static class NetCommands
{
    internal static HostOptions WithConsole(Host host, TextWriter o, LiveConsole? live = null) => new()
    {
        Handler = host.Core.Handler, Credentials = host.Core.Credentials, Clock = host.Core.Clock, Rng = host.Core.Rng,
        MinLevel = host.Core.MinLevel,
        Sink = host.Core.Sink ?? (live is not null ? live.Log
            : (lvl, msg) => o.WriteLine(lvl >= LogLevel.Warn ? $"{lvl.ToString().ToUpperInvariant()}: {msg}" : msg)),
    };

    /// <summary>The live panel for a networked run, when the console can show it (never in tests or piped output).</summary>
    internal static LiveConsole? StartLive(Host host, TextWriter o, AppConfig cfg, string title, int planned)
    {
        if (host.Core.Sink is not null || o is not StatusWriter || !host.LiveView()) return null;
        o.Flush();
        var typical = (cfg.Pacing.MinDelay + cfg.Pacing.MaxDelay) / 2;
        return new LiveConsole(new LiveModel(title, planned, DateTimeOffset.UtcNow, typical)
        {
            MinGap = cfg.Pacing.MinDelay, MaxGap = cfg.Pacing.MaxDelay,
            TopicsPerPage = cfg.Forum.TopicsPerPage, PostsPerPage = cfg.Forum.PostsPerPage, MembersPerPage = cfg.Forum.MembersPerPage,
        }, cfg.Forum.BaseUrl);
    }

    internal static bool LiveMirrorOn(Args a, AppConfig cfg) =>
        !a.Flags.Contains("--no-mirror") && (cfg.Mirror.Live || a.Flags.Contains("--mirror"));

    internal static string LiveMirrorPlanLine(AppConfig cfg) =>
        $"  live mirror: updates {LiveMirror.DirFor(cfg)} as pages arrive (theme CSS/smileys once; new attachments politely after the run)";

    internal static void FinishLiveMirror(LiveMirror? mirror, RunResult res, Host host, TextWriter o)
    {
        if (mirror is null) return;
        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler? onCancel = null;
        if (host.HandleCtrlC)
        {
            onCancel = (_, e) => { e.Cancel = true; cts.Cancel(); };
            Console.CancelKeyPress += onCancel;
        }
        try
        {
            var mr = mirror.Finish(downloadAssets: res.Status == "completed", cancel: cts.Token);
            if (mr.PagesWritten > 0 || mr.AssetsOk > 0 || mr.StopReason is not null)
            {
                var tag = mr.StopReason is null ? "  ok   " : "  WARN ";
                var suffix = mr.StopReason is null ? "." : $" (stopped: {mr.StopReason}).";
                o.WriteLine(string.Create(CultureInfo.InvariantCulture,
                    $"{tag}Live mirror: {mr.PagesWritten:N0} page(s) written, {mr.AssetsOk:N0} asset(s) downloaded ({mr.Bytes / 1048576.0:0.0} MB) in {mr.Dir}{suffix}"));
            }
        }
        finally { if (onCancel is not null) Console.CancelKeyPress -= onCancel; }
    }

    internal static int Finish(RunResult r, TextWriter o, TimeSpan elapsed)
    {
        var ok = r.Status == "completed";
        o.WriteLine((ok ? "  ok   " : r.Status == "interrupted" ? "  WARN " : "  FAIL ") + string.Create(CultureInfo.InvariantCulture,
            $"Run {r.RunId} {r.Status}{(r.Reason is null ? "" : $" ({r.Reason})")}: {r.Requests} request(s), {LiveModel.Size(r.Bytes)} in {LiveModel.Dur(elapsed)}."));
        if (r.DiagnosticPath is not null) o.WriteLine($"  WARN Diagnostic copy: {r.DiagnosticPath}");
        return r.Status switch { "completed" => 0, "interrupted" => 130, _ => 3 };
    }

    internal static (RunResult Result, TimeSpan Elapsed) Execute(RunContext ctx, Host host, string kind, RunnerOptions options, Action<long> steps,
        object? notes = null, LiveConsole? live = null)
    {
        var sw = System.Diagnostics.Stopwatch.StartNew();
        if (live is not null)
        {
            ctx.Fetcher.Activity += a => live.On(a, ctx.Fetcher.Pacer.Multiplier);
            options = options with { OnProgress = live.On };
        }
        RunResult? res = null;
        try { res = Run(ctx, host, kind, options, steps, notes, live); return (res, sw.Elapsed); }
        finally
        {
            live?.Finish(res?.Status ?? "stopped");
            live?.Dispose();
        }
    }

    private static RunResult Run(RunContext ctx, Host host, string kind, RunnerOptions options, Action<long> steps, object? notes, LiveConsole? live = null)
    {
        using var runner = ctx.NewRunner();
        host.OnRunner?.Invoke(runner);
        live?.Attach(runner);
        ConsoleCancelEventHandler? onCancel = null;
        if (host.HandleCtrlC)
        {
            onCancel = (_, e) =>
            {
                if (runner.StopRequested) return; // a second Ctrl+C ends the process
                e.Cancel = true;
                ctx.Log.Info("Ctrl+C: stopping after the current page (press again to quit at once)");
                runner.RequestStop();
            };
            Console.CancelKeyPress += onCancel;
        }
        try { return runner.Execute(kind, options, notes, steps); }
        finally { if (onCancel is not null) Console.CancelKeyPress -= onCancel; }
    }

    // ---- login-test ----------------------------------------------------------------------------------

    public static int LoginTest(Args a, AppConfig cfg, TextWriter o, Host host)
    {
        var clock = host.Core.Clock ?? SystemClock.Instance;
        var urls = new ForumUrls(cfg.Forum.BaseUrl);
        var saved = Crawl.Recon.HasSavedSession(SecretStores.Cookies(cfg, host.Core.Credentials), clock);
        var plan = new List<string>();
        int max;
        if (saved)
        {
            plan.Add($"  GET {urls.UrlFor(Request.BoardIndex())}   (checks the saved session)");
            plan.Add("  if it shows a guest page: the login below (5 more requests)");
            max = 6;
        }
        else
        {
            plan.Add("  No saved session. Login:");
            max = 5;
        }
        plan.Add($"  GET  {urls.UrlFor(Request.LoginPage())}   (twice when the first visit had no cookies)");
        plan.Add($"  POST {urls.UrlFor(Request.LoginPost())}   (username and password from credential store)");
        plan.Add($"  GET  {urls.UrlFor(Request.LoginCheck(cfg.Forum.MemberId))}   (SMF's redirect)");
        plan.Add($"  GET  {urls.UrlFor(Request.BoardIndex())}   (SMF's redirect; must show member {cfg.Forum.MemberId})");
        var text = "login-test plan:\n" + string.Join("\n", plan) + $"\nAt most {max} requests, 3-5 s apart. The cookies are saved (DPAPI) for later runs.";
        if (a.Flags.Contains("--dry-run"))
        {
            o.WriteLine(text);
            o.WriteLine("Dry run: nothing sent.");
            return 0;
        }
        if (!host.Gate(cfg).Confirm(text, max)) return 1;
        using var live = StartLive(host, o, cfg, "login-test", max);
        using var ctx = RunContext.Open(cfg, WithConsole(host, o, live), ["login-test"]);
        FetchResult? board = null;
        var (r, took) = Execute(ctx, host, "login-test", new RunnerOptions { RunQueueItems = false, KeepAwake = false }, _ =>
        {
            ctx.Fetcher.LoadRobots();
            board = ctx.Login.Ensure();
        }, live: live);
        if (board is not null)
            o.WriteLine($"  ok   Logged in as member {board.MemberId} ({(ctx.Login.LoginsPerformed > 0 ? "fresh login" : "saved session")}); cookies {ctx.Jar.Describe()}.");
        return Finish(r, o, took);
    }

    // ---- recon ---------------------------------------------------------------------------------------

    public static int Recon(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host)
    {
        if (a.Flags.Contains("--report")) return ReconReport(cfg, o);
        var policy = new AllowlistPolicy(cfg);
        var inputs = new List<string>(a.Options.GetValueOrDefault("--url") ?? []);
        if (a.Option("--urls-file") is { } file)
        {
            if (!File.Exists(file)) { err.WriteLine($"no such file: {file}"); return 2; }
            inputs.AddRange(File.ReadAllLines(file).Select(l => l.Trim()).Where(l => l.Length > 0 && !l.StartsWith('#')));
        }
        var parsed = inputs.Select(i => Crawl.Recon.Parse(policy, i)).ToList();
        var feed = !a.Flags.Contains("--no-feed");
        var plan = Crawl.Recon.Plan(parsed.Where(p => p.Request is not null).Select(p => p.Request!), feed);
        var clock = host.Core.Clock ?? SystemClock.Instance;
        var saved = Crawl.Recon.HasSavedSession(SecretStores.Cookies(cfg, host.Core.Credentials), clock);
        var lines = new List<string> { "recon plan:" };
        foreach (var r in plan) lines.Add($"  GET {policy.Urls.UrlFor(r)}   ({r})");
        foreach (var p in parsed.Where(p => p.Refusal is not null)) lines.Add($"  refused: {p.Input}   ({p.Refusal})");
        lines.Add(Crawl.Recon.LoginNote(saved));
        var max = Crawl.Recon.MaxRequests(plan.Count, saved);
        lines.Add($"{plan.Count} page(s); at most {max} requests, 3-5 s apart.");
        var text = string.Join("\n", lines);
        if (a.Flags.Contains("--dry-run"))
        {
            o.WriteLine(text);
            o.WriteLine("Dry run: nothing sent.");
            return 0;
        }
        if (!host.Gate(cfg).Confirm(text, max)) return 1;
        using var live = StartLive(host, o, cfg, "recon", max);
        using var ctx = RunContext.Open(cfg, WithConsole(host, o, live), ["recon", .. inputs]);
        List<ReconOutcome>? outcomes = null;
        var pasted = plan.Where(p => p.Kind is not (Kind.BoardIndex or Kind.Feed)).ToList();
        var (res, took) = Execute(ctx, host, "recon", new RunnerOptions { RunQueueItems = false, KeepAwake = false },
            _ => outcomes = Crawl.Recon.Run(ctx, pasted, feed), new { pasted = pasted.Select(p => p.ToString()).ToArray(), feed }, live);
        if (outcomes is not null)
            foreach (var x in outcomes)
                o.WriteLine((x.Class == "valid" ? "  ok   " : "  WARN ") + $"{x.Status} {x.Class,-10} {x.Request}  raw {x.RawId}  ({x.Reason})");
        o.WriteLine("Details from the stored pages: paperwasp recon --report");
        return Finish(res, o, took);
    }

    // ---- crawl --------------------------------------------------------------------------------------

    public static int CrawlCmd(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host)
    {
        var modes = new[] { "--topics", "--members", "--listings" }.Count(a.Flags.Contains) + (a.Options.ContainsKey("--board") ? 1 : 0);
        if (modes > 1) { err.WriteLine("use one of --board, --listings, --topics, --members"); return 2; }
        if (!a.Flags.Contains("--reconcile") && SyncLeftover(cfg) is { } left)
        {
            err.WriteLine($"A sync was interrupted with {left:N0} page(s) still queued: run paperwasp sync to finish it first.");
            return 1;
        }
        if (a.Flags.Contains("--topics")) return TopicsCmd(a, cfg, o, err, host);
        if (a.Flags.Contains("--members")) return MembersCmd(a, cfg, o, err, host);
        var walk = a.Flags.Contains("--listings");
        var boardArgs = a.Options.GetValueOrDefault("--board") ?? [];
        if (walk && boardArgs.Count > 0) { err.WriteLine("use either --listings or --board, not both"); return 2; }
        if (walk) return ListingsCmd(a, cfg, o, err, host);
        if (boardArgs.Count == 0)
        {
            err.WriteLine("usage: paperwasp crawl --board N [--board M]... [--no-children] [--max-pages N] [--dry-run] [--reconcile]\n" +
                          "       paperwasp crawl --listings [--max-pages N] [--dry-run] [--reconcile]");
            return 2;
        }
        var boards = new List<long>();
        foreach (var b in boardArgs)
        {
            if (!long.TryParse(b, NumberStyles.None, CultureInfo.InvariantCulture, out var id) || id <= 0) { err.WriteLine($"not a board id: {b}"); return 2; }
            boards.Add(id);
        }
        var maxPages = int.TryParse(a.Option("--max-pages"), CultureInfo.InvariantCulture, out var mp) ? mp : 0;
        var children = !a.Flags.Contains("--no-children");

        if (!File.Exists(RunContext.RawPath(cfg))) { err.WriteLine("No stored board index yet: run paperwasp recon first."); return 1; }
        BoardCrawlPlan plan;
        string indexNote;
        using (var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg)))
        {
            if (BoardCrawl.LatestIndex(raw, cfg.Forum.MemberId) is not { } latest) { err.WriteLine("No stored board index yet: run paperwasp recon first."); return 1; }
            try { plan = BoardCrawl.Plan(latest.Index, boards, children, cfg.Forum.TopicsPerPage); }
            catch (ArgumentException e) { err.WriteLine(e.Message); return 2; }
            indexNote = $"counts from the board index stored {latest.Response.FetchedAt} (raw {latest.Response.Id})";
        }

        if (a.Flags.Contains("--reconcile"))
        {
            using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
            o.WriteLine($"Reconciliation from the stored pages ({indexNote}; offline):");
            var rec = BoardCrawl.Reconcile(raw, plan, cfg.Forum.PostsPerPage, cfg.Forum.MemberId);
            foreach (var l in rec) o.WriteLine(l);
            return rec.Any(l => l.StartsWith("  WARN", StringComparison.Ordinal)) ? 3 : 0;
        }

        var clock = host.Core.Clock ?? SystemClock.Instance;
        var saved = Crawl.Recon.HasSavedSession(SecretStores.Cookies(cfg, host.Core.Credentials), clock);
        var urls = new ForumUrls(cfg.Forum.BaseUrl);
        var pp = cfg.Forum.PostsPerPage;
        var topicMax = plan.TopicPagesMax(pp);
        var session = saved ? 1 : 5;
        var max = session + (saved ? 4 : 0) + plan.ListingPages + topicMax;
        if (maxPages > 0) max = Math.Min(max, session + (saved ? 4 : 0) + maxPages);
        var lines = new List<string> { $"crawl plan ({indexNote}):" };
        lines.Add($"  GET {urls.UrlFor(Request.BoardIndex())}   (session check{(saved ? "; a login adds 4 if the saved session expired" : "; no saved session, so a login first: 5 requests")})");
        foreach (var b in plan.Boards)
        {
            var range = urls.UrlFor(Request.Board(b.Id, 0)) +
                        (b.ListingPages > 1 ? " .. " + urls.UrlFor(Request.Board(b.Id, (b.ListingPages - 1) * cfg.Forum.TopicsPerPage)) : "");
            var parent = b.ParentId is { } par ? $" (child of {par})" : "";
            lines.Add(string.Create(CultureInfo.InvariantCulture,
                $"  board {b.Id} {b.Name}{parent}: {b.Topics:N0} topics, {b.Posts:N0} posts -> {b.ListingPages} listing page(s): {range}"));
        }
        lines.Add(string.Create(CultureInfo.InvariantCulture,
            $"  topic pages: {urls.UrlFor(Request.Topic(1, 0)).Replace("topic,1.0", "topic,T.START", StringComparison.Ordinal)} for every listed topic, " +
            $"START = 0, {pp}, ... up to its reply count: between {plan.TopicPagesMin:N0} and {topicMax:N0} pages (exact after the listings)"));
        lines.Add("  order: all listing pages first (each board's walk contiguous), then each topic's pages back to back");
        lines.Add("  stops at the first unexpected page (pilot); Ctrl+C stops after the current page; run again to resume");
        if (maxPages > 0) lines.Add($"  --max-pages {maxPages}: stops after {maxPages} pages");
        var useMirror = LiveMirrorOn(a, cfg);
        if (useMirror) lines.Add(LiveMirrorPlanLine(cfg));
        lines.Add(string.Create(CultureInfo.InvariantCulture,
            $"At most {max:N0} requests, 3-5 s apart: about {TimeSpan.FromSeconds(max * 4.5).TotalMinutes:0} min."));
        var text = string.Join("\n", lines);
        if (a.Flags.Contains("--dry-run"))
        {
            o.WriteLine(text);
            o.WriteLine("Dry run: nothing sent.");
            return 0;
        }
        if (!host.Gate(cfg).Confirm(text, max)) return 1;

        using var live = StartLive(host, o, cfg, "crawl --board " + string.Join(",", boards), (int)Math.Min(max, int.MaxValue));
        using var ctx = RunContext.Open(cfg, WithConsole(host, o, live), ["crawl", .. boardArgs.SelectMany(b => new[] { "--board", b })]);
        var mirror = useMirror ? new LiveMirror(ctx, host.Core) : null;
        var options = new RunnerOptions
        {
            MaxPages = maxPages,
            StopAtFirstParseFailure = true,
            MaxParseFailures = cfg.Limits.MaxParseFailures,
            Checks = ctx.Validate.For,
            CatchUp = () => { ctx.CatchUp(); mirror?.OnCatchUp(); },
            Handlers = item => item.Request.Kind switch
            {
                Kind.Board => new ListingHandler(cfg, children),
                Kind.Topic => new TopicHandler(cfg),
                _ => null,
            },
        };
        var (res, took) = Execute(ctx, host, "crawl", options, _ =>
        {
            ctx.Fetcher.LoadRobots();
            ctx.Login.Ensure();
            var seeded = BoardCrawl.Seed(ctx.Queue, plan);
            ctx.Log.Info($"queued page 1 of {seeded} board(s); pending items from an earlier run continue");
        }, new { boards, children, maxPages }, live);
        FinishLiveMirror(mirror, res, host, o);
        o.WriteLine("Reconciliation from the stored pages:");
        foreach (var l in BoardCrawl.Reconcile(ctx.Raw, plan, pp, cfg.Forum.MemberId)) o.WriteLine(l);
        return Finish(res, o, took);
    }

    /// <summary>
    /// crawl --listings (milestone 6, brief §8.15): every listing page of every board and child board, each board's walk
    /// contiguous; no topic pages. Afterwards: distinct topics per board against the index and the exact topic-page count.
    /// </summary>
    private static int ListingsCmd(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host)
    {
        var maxPages = int.TryParse(a.Option("--max-pages"), CultureInfo.InvariantCulture, out var mp) ? mp : 0;
        if (!File.Exists(RunContext.RawPath(cfg))) { err.WriteLine("No stored board index yet: run paperwasp recon first."); return 1; }
        BoardCrawlPlan plan;
        string indexNote;
        using (var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg)))
        {
            if (BoardCrawl.LatestIndex(raw, cfg.Forum.MemberId) is not { } latest) { err.WriteLine("No stored board index yet: run paperwasp recon first."); return 1; }
            plan = BoardCrawl.PlanAll(latest.Index, cfg.Forum.TopicsPerPage, cfg.Forum.RedirectBoards);
            indexNote = $"counts from the board index stored {latest.Response.FetchedAt} (raw {latest.Response.Id})";
        }
        var pp = cfg.Forum.PostsPerPage;

        // what's already in the queue: a walk left unfinished continues; other pending work must finish first
        long otherPending = 0, boardPending = 0;
        string? storedSince = null;
        if (File.Exists(RunContext.ArchivePath(cfg)))
        {
            using var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg));
            otherPending = c.Long("SELECT count(*) FROM work_queue WHERE kind <> 'board' AND status IN ('pending', 'in_progress')");
            boardPending = c.Long("SELECT count(*) FROM work_queue WHERE kind = 'board' AND status IN ('pending', 'in_progress')");
            if (c.UserVersion() >= Archive.ContentVersion)
                storedSince = c.Scalar("SELECT value FROM sync_state WHERE key = $k", ("$k", BoardCrawl.WalkKey)) as string;
        }

        if (a.Flags.Contains("--reconcile"))
        {
            using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
            o.WriteLine($"Listings from the stored pages{(storedSince is null ? "" : $" of the walk begun {storedSince}")} ({indexNote}; offline):");
            var rep = BoardCrawl.ListingsReport(raw, plan, pp, cfg.Forum.MemberId, storedSince);
            foreach (var l in rep.Lines) o.WriteLine(l);
            return rep.AllMatch ? 0 : 3;
        }
        if (otherPending > 0)
        {
            err.WriteLine($"{otherPending} other queued page(s) (topics, members...) are still pending from an earlier crawl: finish them first " +
                          "(run that crawl again), so this walk sends listing pages only.");
            return 1;
        }

        var clock = host.Core.Clock ?? SystemClock.Instance;
        var saved = Crawl.Recon.HasSavedSession(SecretStores.Cookies(cfg, host.Core.Credentials), clock);
        var urls = new ForumUrls(cfg.Forum.BaseUrl);
        var session = saved ? 1 : 5;
        var grow = plan.Boards.Count; // a board can gain a page during the walk
        var max = session + (saved ? 4 : 0) + plan.ListingPages + grow;
        if (maxPages > 0) max = Math.Min(max, session + (saved ? 4 : 0) + maxPages);
        var lines = new List<string> { $"crawl --listings plan ({indexNote}):" };
        lines.Add($"  GET {urls.UrlFor(Request.BoardIndex())}   (session check{(saved ? "; a login adds 4 if the saved session expired" : "; no saved session, so a login first: 5 requests")})");
        foreach (var b in plan.Boards)
        {
            var range = urls.UrlFor(Request.Board(b.Id, 0)) +
                        (b.ListingPages > 1 ? " .. " + urls.UrlFor(Request.Board(b.Id, (b.ListingPages - 1) * cfg.Forum.TopicsPerPage)) : "");
            var parent = b.ParentId is { } par ? $" (child of {par})" : "";
            lines.Add(string.Create(CultureInfo.InvariantCulture,
                $"  board {b.Id} {b.Name}{parent}: {b.Topics:N0} topics -> {b.ListingPages} page(s): {range}"));
        }
        lines.Add(string.Create(CultureInfo.InvariantCulture,
            $"  {plan.Boards.Count} boards, {plan.ListingPages:N0} listing pages (+ up to {grow} if boards gain a page during the walk); redirect boards never requested; no topic pages"));
        lines.Add("  order: board by board, each board's pages back to back (a reply moves a topic to page 1, so each walk takes minutes, not hours)");
        if (boardPending > 0 && storedSince is not null)
            lines.Add($"  continues the walk begun {storedSince}: {boardPending} listing page(s) still queued; pages fetched since then aren't fetched again");
        lines.Add($"  stops after {cfg.Limits.MaxParseFailures} unexpected pages; Ctrl+C stops after the current page; run again to resume");
        if (maxPages > 0) lines.Add($"  --max-pages {maxPages}: stops after {maxPages} pages");
        var useMirror = LiveMirrorOn(a, cfg);
        if (useMirror) lines.Add(LiveMirrorPlanLine(cfg));
        lines.Add(string.Create(CultureInfo.InvariantCulture,
            $"At most {max:N0} requests, 3-5 s apart: about {TimeSpan.FromSeconds(max * 4.5).TotalMinutes:0} min."));
        var text = string.Join("\n", lines);
        if (a.Flags.Contains("--dry-run"))
        {
            o.WriteLine(text);
            o.WriteLine("Dry run: nothing sent.");
            return 0;
        }
        if (!host.Gate(cfg).Confirm(text, max)) return 1;

        using var live = StartLive(host, o, cfg, "crawl --listings", (int)Math.Min(max, int.MaxValue));
        using var ctx = RunContext.Open(cfg, WithConsole(host, o, live), ["crawl", "--listings"]);
        var mirror = useMirror ? new LiveMirror(ctx, host.Core) : null;
        string? since = null;
        var options = new RunnerOptions
        {
            MaxPages = maxPages,
            StopAtFirstParseFailure = false,
            MaxParseFailures = cfg.Limits.MaxParseFailures,
            Checks = ctx.Validate.For,
            CatchUp = () => { ctx.CatchUp(); mirror?.OnCatchUp(); },
            Handlers = item => item.Request.Kind == Kind.Board ? new ListingHandler(cfg, children: true, queueTopics: false, walkSince: since) : null,
        };
        var (res, took) = Execute(ctx, host, "crawl-listings", options, _ =>
        {
            ctx.Fetcher.LoadRobots();
            ctx.Login.Ensure();
            since = BoardCrawl.WalkSince(ctx.Archive, clock.UtcNow);
            var seeded = BoardCrawl.SeedWalk(ctx.Queue, plan, since);
            ctx.Log.Info($"listings walk since {since}: queued page 1 of {seeded} board(s)");
        }, new { listings = true, maxPages }, live);
        FinishLiveMirror(mirror, res, host, o);
        o.WriteLine("Listings from the stored pages of this walk:");
        var report = BoardCrawl.ListingsReport(ctx.Raw, plan, pp, cfg.Forum.MemberId, since);
        foreach (var l in report.Lines) o.WriteLine(l);
        return Finish(res, o, took);
    }

    /// <summary>Items still queued by an interrupted sync, or null when no sync is unfinished.</summary>
    private static long? SyncLeftover(AppConfig cfg)
    {
        if (!File.Exists(RunContext.ArchivePath(cfg))) return null;
        using var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg));
        if (c.UserVersion() < Archive.ContentVersion || Sync.SyncPlanner.State(c, Sync.SyncPlanner.SinceKey) is null) return null;
        var n = c.Long("SELECT count(*) FROM work_queue WHERE status IN ('pending', 'in_progress')");
        return n > 0 ? n : null;
    }

    /// <summary>Queue items of these kinds still pending or in progress (0 without an archive).</summary>
    internal static long PendingOf(AppConfig cfg, params string[] kinds)
    {
        if (!File.Exists(RunContext.ArchivePath(cfg))) return 0;
        using var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg));
        var list = string.Join(",", kinds.Select(k => $"'{k}'"));
        return c.Long($"SELECT count(*) FROM work_queue WHERE kind IN ({list}) AND status IN ('pending', 'in_progress')");
    }

    internal static (bool Saved, int Session, int Relogin, string Line) SessionPlan(AppConfig cfg, Host host)
    {
        var clock = host.Core.Clock ?? SystemClock.Instance;
        var saved = Crawl.Recon.HasSavedSession(SecretStores.Cookies(cfg, host.Core.Credentials), clock);
        var urls = new ForumUrls(cfg.Forum.BaseUrl);
        var line = $"  GET {urls.UrlFor(Request.BoardIndex())}   (session check{(saved ? "; a login adds 4 if the saved session expired" : "; no saved session, so a login first: 5 requests")})";
        return (saved, saved ? 1 : 5, saved ? 4 : 0, line);
    }

    /// <summary>Seconds per request for estimates: the mean gap plus a typical response.</summary>
    internal static double PerRequest(AppConfig cfg) => (cfg.Pacing.MinDelay + cfg.Pacing.MaxDelay) / 2 + 0.4;

    /// <summary>
    /// crawl --topics (milestone 7, brief §8.15, D42, D19): every page of every listed topic, seeded from the tables built
    /// from the stored listings. Stored pages that are still current (including the pilot's, where the topic hasn't
    /// changed) aren't fetched again. Catch-up every 500 pages; stops after more than max_parse_failures unexpected pages.
    /// </summary>
    private static int TopicsCmd(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host)
    {
        var maxPages = int.TryParse(a.Option("--max-pages"), CultureInfo.InvariantCulture, out var mp) ? mp : 0;
        var pp = cfg.Forum.PostsPerPage;
        if (!File.Exists(RunContext.ArchivePath(cfg)) || !File.Exists(RunContext.RawPath(cfg)))
        {
            err.WriteLine("No listings yet: run paperwasp crawl --listings first.");
            return 1;
        }
        if (a.Flags.Contains("--reconcile"))
        {
            using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
            if (BoardCrawl.LatestIndex(raw, cfg.Forum.MemberId) is not { } latest) { err.WriteLine("No stored board index yet."); return 1; }
            var all = BoardCrawl.PlanAll(latest.Index, cfg.Forum.TopicsPerPage, cfg.Forum.RedirectBoards);
            o.WriteLine($"Reconciliation of every board from the stored pages (board index stored {latest.Response.FetchedAt}; offline; parses every stored topic page)...");
            var rec = BoardCrawl.Reconcile(raw, all, pp, cfg.Forum.MemberId);
            foreach (var l in rec) o.WriteLine(l);
            return rec.Any(l => l.StartsWith("  WARN", StringComparison.Ordinal)) ? 3 : 0;
        }
        if (PendingOf(cfg, "board") > 0)
        {
            err.WriteLine("Listing pages are still queued from an unfinished listings walk: finish it first (paperwasp crawl --listings), " +
                          "so the topic crawl works from complete listings.");
            return 1;
        }
        if (PendingOf(cfg, "member_list", "profile", "avatar") > 0)
        {
            err.WriteLine("Member pages are still queued: finish paperwasp crawl --members first, so this run sends topic pages only.");
            return 1;
        }
        TopicCrawlPlan plan;
        string? walk;
        using (var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg)))
        {
            if (c.UserVersion() < Archive.ContentVersion || c.Long("SELECT count(*) FROM topics") == 0)
            {
                err.WriteLine("No listed topics yet: run paperwasp crawl --listings first.");
                return 1;
            }
            plan = TopicCrawl.Plan(c, pp);
            walk = c.Scalar("SELECT value FROM sync_state WHERE key = $k", ("$k", BoardCrawl.WalkKey)) as string;
        }

        var (saved, session, relogin, sessionLine) = SessionPlan(cfg, host);
        var urls = new ForumUrls(cfg.Forum.BaseUrl);
        var N = PlanText.N;
        var fetch = plan.ToFetch;
        if (maxPages > 0) fetch = Math.Min(fetch, maxPages);
        var max = session + relogin + fetch;
        var lines = new List<string> { $"crawl --topics plan (from the stored listings{(walk is null ? "" : $" of the walk begun {walk}")}):", sessionLine };
        lines.Add($"  {N(plan.Topics)} listed topics, {N(plan.TopicPages)} topic pages in all{(plan.MovedStubs > 0 ? $" ({N(plan.MovedStubs)} moved stubs: 1 request each, SMF redirects to the target)" : "")}");
        lines.Add($"  already stored and current: {N(plan.Current + plan.Unchanged)} page(s) ({N(plan.Unchanged)} stored before the listings walk, topic unchanged since)");
        lines.Add($"  to fetch: {N(plan.ToFetch)} page(s): {N(plan.NewPages)} new, {N(plan.Requeued)} again ({N(plan.ChangedTopics)} topic(s) changed since their pages were stored)" +
                  (plan.AlreadyQueued > 0 ? $", {N(plan.AlreadyQueued)} still queued from an earlier run" : ""));
        if (plan.FailedSkipped > 0) lines.Add($"  failed earlier, not retried: {N(plan.FailedSkipped)} page(s)");
        var sample = plan.Pages.Take(2).Concat(plan.Pages.Skip(Math.Max(2, plan.Pages.Count - 1))).ToList();
        if (sample.Count > 0)
            lines.Add("  e.g. " + string.Join(", ", sample.Select(p => urls.UrlFor(Request.Topic(p.TopicId, p.Start)))));
        lines.Add($"  pages: {urls.UrlFor(Request.Topic(1, 0)).Replace("topic,1.0", "topic,T.START", StringComparison.Ordinal)}, START = 0, {pp}, {pp * 2}, ... (computed from each topic's reply count)");
        lines.Add("  order: topic by topic (ascending id), each topic's pages back to back; a topic that grows during the crawl gets its new page(s) too");
        lines.Add($"  tables are updated every 500 pages; stops after more than {cfg.Limits.MaxParseFailures} unexpected pages; a page the server keeps failing on is set aside");
        lines.Add("  Ctrl+C stops after the current page; run the same command again to continue where it stopped");
        if (maxPages > 0) lines.Add($"  --max-pages {maxPages}: stops after {maxPages} pages");
        var useMirror = LiveMirrorOn(a, cfg);
        if (useMirror) lines.Add(LiveMirrorPlanLine(cfg));
        var likely = session + fetch;
        lines.Add($"About {N(likely)} requests{(relogin > 0 ? $" ({N(max)} if the saved session has expired)" : "")}, 3-5 s apart: about " +
                  $"{PlanText.Duration(likely, PerRequest(cfg))} (plus retries of pages that fail, and new pages of topics that grow).");
        var text = string.Join("\n", lines);
        if (a.Flags.Contains("--dry-run"))
        {
            o.WriteLine(text);
            o.WriteLine("Dry run: nothing sent.");
            return 0;
        }
        if (plan.ToFetch == 0) { o.WriteLine(text); o.WriteLine("  ok   Every topic page is stored and current: nothing to fetch."); return 0; }
        if (!host.Gate(cfg).Confirm(text, max)) return 1;

        using var live = StartLive(host, o, cfg, "crawl --topics", (int)Math.Min(max, int.MaxValue));
        using var ctx = RunContext.Open(cfg, WithConsole(host, o, live), ["crawl", "--topics"]);
        var mirror = useMirror ? new LiveMirror(ctx, host.Core) : null;
        var options = new RunnerOptions
        {
            MaxPages = maxPages,
            StopAtFirstParseFailure = false,
            MaxParseFailures = cfg.Limits.MaxParseFailures,
            Checks = ctx.Validate.For,
            CatchUp = () => { ctx.CatchUp(); mirror?.OnCatchUp(); },
            Handlers = item => item.Request.Kind == Kind.Topic ? new TopicHandler(cfg) : null,
        };
        var (res, took) = Execute(ctx, host, "crawl-topics", options, _ =>
        {
            ctx.Fetcher.LoadRobots();
            ctx.Login.Ensure();
            ctx.CatchUp(); // the plan reads the tables: bring them up to date first
            var now = TopicCrawl.Plan(ctx.Archive.Connection, pp);
            var seeded = TopicCrawl.Seed(ctx.Archive, ctx.Queue, now);
            ctx.Log.Info($"topic crawl: queued {seeded:N0} page(s) ({now.NewPages:N0} new, {now.Requeued:N0} again); {now.AlreadyQueued:N0} already queued");
        }, new { topics = true, maxPages }, live);
        FinishLiveMirror(mirror, res, host, o);
        o.WriteLine(res.Status == "completed"
            ? "  ok   Topic pages done. Next: paperwasp verify (posts per topic and per board against the index), then paperwasp crawl --members."
            : "Run the same command again to continue.");
        return Finish(res, o, took);
    }

    /// <summary>
    /// crawl --members (milestone 7, brief §8.15, D47): the whole member list (sorted by name), the profile of every member
    /// who has posted (from the archived posts), and each forum-hosted avatar once.
    /// </summary>
    private static int MembersCmd(Args a, AppConfig cfg, TextWriter o, TextWriter err, Host host)
    {
        var maxPages = int.TryParse(a.Option("--max-pages"), CultureInfo.InvariantCulture, out var mp) ? mp : 0;
        if (!File.Exists(RunContext.ArchivePath(cfg))) { err.WriteLine("No archive yet: run the listings and topic crawls first."); return 1; }
        if (PendingOf(cfg, "board", "topic") > 0)
        {
            err.WriteLine("Listing or topic pages are still queued: finish paperwasp crawl --topics first (profiles come from the archived posts).");
            return 1;
        }
        MemberCrawlPlan plan;
        long topicPagesLeft;
        using (var c = Db.OpenReadOnly(RunContext.ArchivePath(cfg)))
        {
            if (c.UserVersion() < Archive.ContentVersion) { err.WriteLine("No archived posts yet: run paperwasp crawl --topics first."); return 1; }
            plan = MemberCrawl.Plan(c, cfg.Forum.MembersPerPage);
            topicPagesLeft = TopicCrawl.Plan(c, cfg.Forum.PostsPerPage).ToFetch;
        }
        // profiles come from the archived posts: before the topic crawl is done, most posters aren't known yet
        var notReady = topicPagesLeft > 0
            ? $"the topic crawl isn't finished ({PlanText.N(topicPagesLeft)} topic page(s) to go), so most posters aren't known yet: run paperwasp crawl --topics first"
            : null;
        if (notReady is not null && !a.Flags.Contains("--dry-run")) { err.WriteLine("Not yet: " + notReady + "."); return 1; }
        var (_, session, relogin, sessionLine) = SessionPlan(cfg, host);
        var urls = new ForumUrls(cfg.Forum.BaseUrl);
        var N = PlanText.N;
        var mpp = cfg.Forum.MembersPerPage;
        var listPages = plan.MemberListStarted ? plan.MemberListPending : plan.MemberListPages;
        var avatarsMax = plan.ProfilesToFetch + plan.AvatarsQueued;
        var expected = session + listPages + plan.ProfilesToFetch + plan.AvatarsQueued + (long)Math.Ceiling(plan.ProfilesToFetch * 0.16);
        var max = session + relogin + listPages + (plan.MemberListStarted ? 0 : 10) + plan.ProfilesToFetch + avatarsMax;
        if (maxPages > 0) { max = Math.Min(max, session + relogin + maxPages); expected = Math.Min(expected, session + maxPages); }
        var lines = new List<string> { "crawl --members plan:", sessionLine };
        lines.Add(plan.MemberListStarted
            ? $"  member list: {N(plan.MemberListPending)} page(s) still queued from an earlier run"
            : $"  member list: {urls.UrlFor(Request.MemberList(0))} .. {urls.UrlFor(Request.MemberList((plan.MemberListPages - 1) * mpp))}: about {N(plan.MemberListPages)} pages " +
              $"(~{N(MemberCrawl.EstimatedMembers)} members when last counted; page 1 gives the real count)");
        lines.Add($"  profiles: {N(plan.Posters)} members have posted; {N(plan.ProfilesDone)} done, {N(plan.ProfilesToFetch)} to fetch: " +
                  $"{urls.UrlFor(Request.Profile(1)).Replace("u=1", "u=N", StringComparison.Ordinal)}");
        lines.Add("  avatars: each one on the forum's own avatar paths, once (about 1 in 6 posters had one last time); off-site avatars are recorded, never fetched" +
                  (plan.AvatarsQueued > 0 ? $"; {N(plan.AvatarsQueued)} still queued" : ""));
        lines.Add("  order: member list pages, then profiles by member id, then avatars");
        lines.Add($"  tables are updated every 500 pages; stops after more than {cfg.Limits.MaxParseFailures} unexpected pages; Ctrl+C stops after the current page; run again to continue");
        if (maxPages > 0) lines.Add($"  --max-pages {maxPages}: stops after {maxPages} pages");
        var useMirror = LiveMirrorOn(a, cfg);
        if (useMirror) lines.Add(LiveMirrorPlanLine(cfg));
        lines.Add($"About {N(expected)} requests (at most {N(max)}), 3-5 s apart: about {PlanText.Duration(expected, PerRequest(cfg))}.");
        var text = string.Join("\n", lines);
        if (a.Flags.Contains("--dry-run"))
        {
            o.WriteLine(text);
            if (notReady is not null) o.WriteLine("  WARN " + notReady + ".");
            o.WriteLine("Dry run: nothing sent.");
            return 0;
        }
        if (!host.Gate(cfg).Confirm(text, max)) return 1;

        using var live = StartLive(host, o, cfg, "crawl --members", (int)Math.Min(max, int.MaxValue));
        using var ctx = RunContext.Open(cfg, WithConsole(host, o, live), ["crawl", "--members"]);
        var mirror = useMirror ? new LiveMirror(ctx, host.Core) : null;
        var options = new RunnerOptions
        {
            MaxPages = maxPages,
            StopAtFirstParseFailure = false,
            MaxParseFailures = cfg.Limits.MaxParseFailures,
            Checks = ctx.Validate.For,
            CatchUp = () => { ctx.CatchUp(); mirror?.OnCatchUp(); },
            Handlers = item => item.Request.Kind switch
            {
                Kind.MemberList => new MemberListHandler(cfg),
                Kind.Profile => new ProfileHandler(urls),
                _ => null,
            },
        };
        var (res, took) = Execute(ctx, host, "crawl-members", options, _ =>
        {
            ctx.Fetcher.LoadRobots();
            ctx.Login.Ensure();
            ctx.CatchUp();
            var (list, profiles) = MemberCrawl.Seed(ctx.Archive, ctx.Queue);
            ctx.Log.Info($"members: {(list ? "queued member list page 1" : "member list already queued")}, {profiles:N0} profile(s) queued");
        }, new { members = true, maxPages }, live);
        FinishLiveMirror(mirror, res, host, o);
        if (res.Status == "completed") o.WriteLine("  ok   Members step done. Next: paperwasp verify.");
        return Finish(res, o, took);
    }

    private static int ReconReport(AppConfig cfg, TextWriter o)
    {
        if (!File.Exists(RunContext.ArchivePath(cfg))) { o.WriteLine("No data yet."); return 1; }
        using var raw = new RawStore(RunContext.RawPath(cfg), new SecretRegistry());
        using var archive = new Archive(RunContext.ArchivePath(cfg));
        var (run, responses) = Crawl.Recon.Report(archive, raw);
        if (run is null) { o.WriteLine("No recon run yet."); return 1; }
        o.WriteLine($"Recon run {run.Id}: {run.Status}, started {run.StartedAt}, {run.Requests} requests.");
        foreach (var s in responses)
            o.WriteLine(string.Create(CultureInfo.InvariantCulture,
                $"  raw {s.Id}: {s.Method} {s.Url} -> {s.Status} {s.RClass} {s.BodyLen} B, member {s.MemberId?.ToString(CultureInfo.InvariantCulture) ?? "-"}, {s.SmfVersion ?? "-"} ({s.Reason})"));
        o.WriteLine();
        foreach (var line in Crawl.ReconReport.Build(cfg, responses, raw.Text)) o.WriteLine(line);
        return 0;
    }

    // ---- status and raw ------------------------------------------------------------------------------

    public static int Status(AppConfig cfg, TextWriter o)
    {
        o.WriteLine($"Data folder: {cfg.Paths.DataDir}");
        if (!File.Exists(RunContext.ArchivePath(cfg)) || !File.Exists(RunContext.RawPath(cfg)))
        {
            o.WriteLine("No data yet (nothing has been fetched).");
            return 0;
        }
        using var raw = new RawStore(RunContext.RawPath(cfg), new SecretRegistry());
        using var archive = new Archive(RunContext.ArchivePath(cfg));
        var t = raw.Totals();
        o.WriteLine(string.Create(CultureInfo.InvariantCulture,
            $"Raw store: {t.Responses} responses, {t.Blobs} distinct bodies, {t.RawBytes / 1048576.0:0.0} MB raw -> {t.StoredBytes / 1048576.0:0.0} MB stored"));
        if (t.ByClass.Count > 0) o.WriteLine("  by class: " + string.Join(", ", t.ByClass.Select(kv => $"{kv.Key} {kv.Value}")));
        var counts = new WorkQueue(archive, new ForumUrls(cfg.Forum.BaseUrl)).Counts();
        o.WriteLine("Work queue: " + (counts.Count == 0 ? "empty" : string.Join(", ", counts.Select(kv => $"{kv.Key} {kv.Value}"))));
        o.WriteLine(RunLock.IsHeld(Path.Combine(cfg.Paths.DataDir, "run.lock")) ? "A run is in progress." : "No run in progress.");
        o.WriteLine("Recent runs:");
        foreach (var r in archive.RecentRuns())
            o.WriteLine($"  {r.Id,4} {r.Kind,-11} {r.StartedAt} {r.Status,-11} {r.Requests,6} req  {r.StopReason}");
        return 0;
    }

    public static int Raw(Args a, AppConfig cfg, TextWriter o, TextWriter err)
    {
        if (a.Words.ElementAtOrDefault(1) == "parse-check") return ParseCheckCmd(a, cfg, o);
        if (!File.Exists(RunContext.RawPath(cfg))) { o.WriteLine("No raw store yet."); return 1; }
        switch (a.Words.ElementAtOrDefault(1))
        {
            case "show":
            {
                // writes one stored body to a file (forum content: keep it outside the project folder)
                if (!long.TryParse(a.Words.ElementAtOrDefault(2), CultureInfo.InvariantCulture, out var rid) || a.Option("--out") is not { } outPath)
                {
                    o.WriteLine("usage: paperwasp raw show ID --out FILE");
                    return 2;
                }
                using var raw = RawStore.OpenReadOnly(RunContext.RawPath(cfg));
                if (raw.Get(rid) is not { } s) { o.WriteLine($"No response {rid}."); return 1; }
                File.WriteAllBytes(outPath, raw.Body(s));
                o.WriteLine($"Response {rid}: {s.Kind} {s.Url} {s.Status} {s.RClass}, {s.BodyLen} bytes -> {outPath}");
                return 0;
            }
            case "verify":
            {
                using var raw = new RawStore(RunContext.RawPath(cfg), new SecretRegistry());
                var limit = int.TryParse(a.Option("--limit"), CultureInfo.InvariantCulture, out var l) ? l : 100;
                var problems = raw.Verify(limit);
                foreach (var p in problems) o.WriteLine("  " + p);
                o.WriteLine(problems.Count == 0 ? $"Raw store OK: {raw.Totals().Blobs} bodies verified." : $"{problems.Count} problem(s).");
                return problems.Count == 0 ? 0 : 1;
            }
            case "train-dict":
            {
                using var lk = RunLock.Acquire(cfg.Paths.DataDir, [], ["raw", "train-dict"]);
                using var raw = new RawStore(RunContext.RawPath(cfg), new SecretRegistry());
                var id = raw.TrainDictionary();
                o.WriteLine(id is null ? "Too few stored pages to train a dictionary (need 50)." : $"Dictionary {id} trained; new bodies use it.");
                return 0;
            }
            default:
                err.WriteLine("usage: paperwasp raw verify [--limit N] | raw train-dict | raw parse-check [--path RAW] [--limit N]");
                return 2;
        }
    }

    /// <summary>raw parse-check: today's structure checks over every stored page (no request). --path reads another
    /// raw store read-only (e.g. a copy of the old tool's).</summary>
    private static int ParseCheckCmd(Args a, AppConfig cfg, TextWriter o)
    {
        var path = a.Option("--path") ?? RunContext.RawPath(cfg);
        if (!File.Exists(path)) { o.WriteLine($"No raw store at {path}."); return 1; }
        var limit = int.TryParse(a.Option("--limit"), CultureInfo.InvariantCulture, out var l) ? l : 50;
        using var raw = RawStore.OpenReadOnly(path);
        if (a.Flags.Contains("--posts"))
        {
            o.WriteLine($"Running the full post parser ({Parsers.PostsParser.Version}) over stored topic pages in {path} (read-only, no requests)...");
            var pr = Checks.ParseCheck.Posts(raw, new Parsers.PostsParser(cfg.Forum.BaseUrl, Parsers.TimeParser.For(cfg)), cfg.Forum.MemberId, limit,
                n => o.WriteLine($"  {n} pages parsed"));
            foreach (var p in pr.Problems) o.WriteLine("  " + p);
            var (pages, bad) = pr.ByKind.GetValueOrDefault("pages");
            o.WriteLine($"{pages:N0} pages ({pr.ByKind.GetValueOrDefault("posts").Ok:N0} posts) parse; {bad:N0} fail.");
            return bad == 0 ? 0 : 1;
        }
        o.WriteLine($"Checking stored pages in {path} with {Parsers.Validate.Versions} (read-only, no requests)...");
        var res = Checks.ParseCheck.Run(raw, new Parsers.Validate(cfg), cfg.Forum.MemberId, limit,
            n => o.WriteLine($"  {n} pages checked"));
        foreach (var (kind, (ok, bad)) in res.ByKind) o.WriteLine($"  {kind,-12} {ok,7} ok  {bad,5} unexpected");
        foreach (var p in res.Problems) o.WriteLine("  " + p);
        var total = res.ByKind.Values.Sum(v => v.Problems);
        o.WriteLine(total == 0 ? $"All {res.Checked} pages pass." : $"{total} of {res.Checked} pages fail the structure checks.");
        return total == 0 ? 0 : 1;
    }
}