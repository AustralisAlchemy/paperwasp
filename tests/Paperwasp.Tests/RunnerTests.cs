using System.Net;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

/// <summary>A data folder, the fake forum and everything a run needs, against no network.</summary>
public sealed class CrawlRig : IDisposable
{
    public TempDir Dir { get; } = new();
    public FakeClock Clock { get; } = new();
    public FakeForum Forum { get; }
    public MemoryCredentialStore Creds { get; } = new();
    public AppConfig Config { get; }
    public List<string> Lines { get; } = [];

    public CrawlRig(Action<AppConfig>? tweak = null)
    {
        Forum = new FakeForum(Clock);
        Config = TestKit.Config(c =>
        {
            c.Paths.DataDir = Dir.Path;
            c.Paths.CookieFile = Dir.File("cookies.dpapi");
            c.Paths.BackupDir = Path.Combine(Dir.Path, "backup"); // as in WriteConfig: never the real backup folder
            tweak?.Invoke(c);
        });
        Creds.Set(Config.CredentialTarget, FakeForum.Username, FakeForum.Password);
    }

    public HostOptions Host => new()
    {
        Handler = () => Forum, Credentials = Creds, Clock = Clock, Rng = new Random(1),
        Sink = (l, m) => { lock (Lines) Lines.Add($"{l}: {m}"); },
    };

    public RunContext Open() => RunContext.Open(Config, Host, ["test"]);

    /// <summary>Requests the forum saw for a URL.</summary>
    public int Hits(string url) => Forum.Requests.Count(r => r.Url == url);

    public void Dispose() => Dir.Dispose();
}

/// <summary>A listing handler stand-in: board N page 0 queues topics N*100+1 .. N*100+count.</summary>
public sealed class TopicsHandler(int count) : IPageHandler
{
    public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
    {
        if (result.Request.Kind != Kind.Board) return;
        for (var i = 1; i <= count; i++) queue.Add(Request.Topic(result.Request.Id!.Value * 100 + i), Priority.Topic);
    }
}

public class RunnerTests
{
    private static RunnerOptions Opts(IPageHandler? h = null, int maxPages = 0, StructureCheck? check = null, bool pilot = false) => new()
    {
        Handlers = _ => h, MaxPages = maxPages, KeepAwake = false, Checks = _ => check, StopAtFirstParseFailure = pilot,
    };

    private static string U(Request r) => new ForumUrls(TestKit.Base).UrlFor(r);

    [Fact]
    public void A_crawl_fetches_each_page_once_and_keeps_every_exchange()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Queue.Add(Request.Board(3), Priority.Listing);
        var res = ctx.NewRunner().Execute("crawl", Opts(new TopicsHandler(12)), beforeQueue: _ => ctx.Login.Ensure());
        Assert.Equal("completed", res.Status);
        Assert.Equal(13, res.Pages);
        Assert.Equal(13, ctx.Queue.Counts()[QStatus.Done]);
        for (var i = 1; i <= 12; i++) Assert.Equal(1, rig.Hits(U(Request.Topic(300 + i))));
        // login (5) + 13 pages; every exchange kept exactly once, in both stores
        Assert.Equal(18, rig.Forum.Requests.Count);
        Assert.Equal(18, ctx.Raw.Totals().Responses);
        Assert.Equal(18, ctx.Archive.FetchCount(res.RunId));
        Assert.Equal(18, res.Requests);
        var run = ctx.Archive.Run(res.RunId)!;
        Assert.Equal("completed", run.Status);
        Assert.Equal(18, run.Requests);
        // fetch_log rows name their queue item; raw rows their run
        Assert.Equal(13, ctx.Archive.Connection.Long("SELECT count(DISTINCT queue_id) FROM fetch_log WHERE queue_id IS NOT NULL"));
        Assert.Equal(18, ctx.Raw.ForRun(res.RunId).Count);
        var item = ctx.Queue.For(Request.Topic(305))!;
        Assert.Equal(U(Request.Topic(305)), ctx.Raw.Get(item.LastRawId!.Value)!.Url);
        // pacing: at least the 2 s floor between every pair of requests
        Assert.True(rig.Clock.TotalSlept >= 17 * 3.0 * 0.999); // 17 gaps of at least min_delay
    }

    [Fact]
    public void Ctrl_C_mid_run_then_resume_loses_at_most_the_page_in_flight()
    {
        using var rig = new CrawlRig();
        Runner? runner = null;
        var topicHits = 0;
        rig.Forum.Intercept = req =>
        {
            if (req.RequestUri!.AbsolutePath.Contains("/topic,", StringComparison.Ordinal) && ++topicHits == 7) runner!.RequestStop();
            return null;
        };
        RunResult first;
        using (var ctx = rig.Open())
        {
            ctx.Queue.Add(Request.Board(3), Priority.Listing);
            runner = ctx.NewRunner();
            first = runner.Execute("crawl", Opts(new TopicsHandler(20)), beforeQueue: _ => ctx.Login.Ensure());
            Assert.Equal("interrupted", first.Status);
            Assert.Equal("interrupted", ctx.Archive.Run(first.RunId)!.Status);
            Assert.Equal(0, ctx.Queue.Counts().GetValueOrDefault(QStatus.InProgress));
        }
        rig.Forum.Intercept = null;
        using (var ctx = rig.Open())
        {
            var second = ctx.NewRunner().Execute("crawl", Opts(new TopicsHandler(20)), beforeQueue: _ => ctx.Login.Ensure());
            Assert.Equal("completed", second.Status);
            Assert.Equal(21, ctx.Queue.Counts()[QStatus.Done]);
        }
        var duplicates = Enumerable.Range(1, 20).Sum(i => Math.Max(0, rig.Hits(U(Request.Topic(300 + i))) - 1));
        Assert.True(duplicates <= 1, $"{duplicates} pages fetched twice");
        Assert.Equal(1, rig.Hits(U(Request.Board(3))));
        Assert.All(Enumerable.Range(1, 20), i => Assert.True(rig.Hits(U(Request.Topic(300 + i))) >= 1));
    }

    [Fact]
    public void Ctrl_C_before_the_next_page_sends_nothing()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        for (var i = 1; i <= 5; i++) ctx.Queue.Add(Request.Topic(i), Priority.Topic);
        var runner = ctx.NewRunner();
        var before = rig.Forum.Requests.Count;
        runner.RequestStop(); // the token is cancelled: the next pacer wait throws
        var res = runner.Execute("crawl", Opts());
        Assert.Equal("interrupted", res.Status);
        Assert.Equal(before, rig.Forum.Requests.Count);
        Assert.Equal(5, ctx.Queue.PendingCount);
    }

    [Fact]
    public void A_page_failing_every_time_is_set_aside_then_failed_after_seven_requests()
    {
        using var rig = new CrawlRig();
        var bad = U(Request.Topic(14152));
        rig.Forum.Routes[bad] = _ => FakeForum.Html(500, "<!-- SHTML Wrapper - 500 Server Error -->");
        using (var ctx = rig.Open())
        {
            ctx.Login.Ensure();
            ctx.Queue.Add(Request.Topic(14152), Priority.Topic);
            ctx.Queue.Add(Request.Topic(2), Priority.Topic);
        }
        var statuses = new List<string>();
        for (var round = 0; round < 6; round++)
        {
            using var ctx = rig.Open();
            var res = ctx.NewRunner().Execute("crawl", Opts());
            statuses.Add(res.Status);
            rig.Clock.Advance(TimeSpan.FromHours(1.01));
        }
        Assert.Equal(7, rig.Hits(bad)); // 3 tries, then one per round for 4 rounds
        Assert.Equal(["stopped", "stopped", "stopped", "stopped", "completed", "completed"], statuses);
        using var c2 = rig.Open();
        var item = c2.Queue.For(Request.Topic(14152))!;
        Assert.Equal(QStatus.Failed, item.Status);
        Assert.Equal(QStatus.Done, c2.Queue.For(Request.Topic(2))!.Status);
        Assert.Equal(1, rig.Hits(U(Request.Topic(2))));
        Assert.Contains(rig.Lines, l => l.Contains("waiting to be retried", StringComparison.Ordinal));
    }

    [Fact]
    public void A_guest_page_mid_run_logs_in_again_and_refetches()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        rig.Clock.Advance(TimeSpan.FromMinutes(10));
        for (var i = 1; i <= 3; i++) ctx.Queue.Add(Request.Topic(i), Priority.Topic);
        rig.Forum.Intercept = req =>
        {
            if (req.RequestUri!.OriginalString == U(Request.Topic(2)) && rig.Hits(U(Request.Topic(2))) == 1) rig.Forum.ExpireLogins();
            return null;
        };
        var res = ctx.NewRunner().Execute("crawl", Opts());
        Assert.Equal("completed", res.Status);
        Assert.Equal(2, rig.Forum.Logins);
        Assert.Equal(3, ctx.Queue.Counts()[QStatus.Done]);
        Assert.Equal(1, res.Outcomes["relogin"]);
        Assert.Equal(2, rig.Hits(U(Request.Topic(2))));
    }

    [Fact]
    public void Not_found_pages_are_evidence_not_failures()
    {
        using var rig = new CrawlRig();
        rig.Forum.Routes[U(Request.Topic(9))] = _ => FakeForum.MemberPage(FakeForum.FatalError("The topic or board you are looking for appears to be either missing or off limits to you."), status: 404);
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        ctx.Queue.Add(Request.Topic(9), Priority.Topic);
        var res = ctx.NewRunner().Execute("crawl", Opts());
        Assert.Equal("completed", res.Status);
        Assert.Equal(QStatus.NotFound, ctx.Queue.For(Request.Topic(9))!.Status);
        Assert.NotNull(ctx.Queue.For(Request.Topic(9))!.LastVerified);
    }

    [Fact]
    public void Unexpected_pages_stop_the_crawl_after_max_parse_failures_with_a_diagnostic_copy()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        for (var i = 1; i <= 8; i++) ctx.Queue.Add(Request.Topic(i), Priority.Topic);
        StructureCheck check = (r, _) => r.Kind == Kind.Topic && r.Id % 2 == 0 ? "no posts on the page" : null;
        var res = ctx.NewRunner().Execute("crawl", Opts(check: check));
        Assert.Equal("stopped", res.Status);
        Assert.Contains("max_parse_failures", res.Reason);
        Assert.Equal(4, ctx.Queue.Counts()[QStatus.ParseFailed]); // the 4th one (> 3) stops it
        Assert.NotNull(res.DiagnosticPath);
        Assert.True(File.Exists(res.DiagnosticPath));
        Assert.Equal(ctx.Queue.Counts()[QStatus.ParseFailed], ctx.Raw.Iterate(classes: ["unexpected"]).Count()); // all kept, labelled
    }

    [Fact]
    public void The_pilot_stops_at_the_first_unexpected_page()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        for (var i = 1; i <= 3; i++) ctx.Queue.Add(Request.Topic(i), Priority.Topic);
        var res = ctx.NewRunner().Execute("crawl", Opts(check: (r, _) => r.Id == 2 ? "bad" : null, pilot: true));
        Assert.Equal("stopped", res.Status);
        Assert.Contains("pilot", res.Reason);
        Assert.Equal(1, ctx.Queue.PendingCount);
    }

    [Fact]
    public void A_handler_surprise_rolls_back_its_queue_rows()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        ctx.Queue.Add(Request.Board(5), Priority.Listing);
        var res = ctx.NewRunner().Execute("crawl", Opts(new ThrowingHandler()));
        Assert.Equal(QStatus.ParseFailed, ctx.Queue.For(Request.Board(5))!.Status);
        Assert.Null(ctx.Queue.For(Request.Topic(501)));
        Assert.Equal("completed", res.Status);
    }

    private sealed class ThrowingHandler : IPageHandler
    {
        public void Handle(WorkItem item, FetchResult result, WorkQueue queue)
        {
            queue.Add(Request.Topic(501), Priority.Topic);
            throw new UnexpectedStructure("listing count mismatch");
        }
    }

    [Fact]
    public void A_block_stops_the_run_keeps_the_page_and_writes_a_diagnostic()
    {
        using var rig = new CrawlRig();
        rig.Forum.Routes[U(Request.Topic(2))] = _ => FakeForum.Html(429, "<html>Too Many Requests</html>");
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        for (var i = 1; i <= 3; i++) ctx.Queue.Add(Request.Topic(i), Priority.Topic);
        var res = ctx.NewRunner().Execute("crawl", Opts());
        Assert.Equal("stopped", res.Status);
        Assert.Contains("429", res.Reason);
        Assert.Equal(1, rig.Hits(U(Request.Topic(2))));
        Assert.Equal(0, rig.Hits(U(Request.Topic(3))));
        Assert.Equal(QStatus.Pending, ctx.Queue.For(Request.Topic(2))!.Status);
        Assert.Contains("Too Many Requests", File.ReadAllText(res.DiagnosticPath!));
        Assert.Single(ctx.Raw.Iterate(classes: ["blocked"]));
        Assert.Equal("stopped", ctx.Archive.Run(res.RunId)!.Status);
    }

    [Fact]
    public void Page_limit_and_refused_items()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        ctx.Queue.Add(Request.Board(47), Priority.Listing); // a redirect board: the allowlist refuses it
        for (var i = 1; i <= 5; i++) ctx.Queue.Add(Request.Topic(i), Priority.Topic);
        var res = ctx.NewRunner().Execute("crawl", Opts(maxPages: 2));
        Assert.Equal("stopped", res.Status);
        Assert.Contains("page limit", res.Reason);
        Assert.Equal(QStatus.Failed, ctx.Queue.For(Request.Board(47))!.Status);
        Assert.Equal(0, rig.Hits(U(Request.Board(47))));
        Assert.Equal(2, ctx.Queue.Counts()[QStatus.Done]);
    }

    [Fact]
    public void A_second_run_is_refused_while_one_holds_the_lock()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        Assert.Throws<RunLockHeld>(() => rig.Open());
    }

    [Fact]
    public void Abandoned_running_rows_are_closed_at_the_next_run()
    {
        using var rig = new CrawlRig();
        using (var ctx = rig.Open()) ctx.Archive.StartRun("crawl", pid: 999_999);
        using var c2 = rig.Open();
        var res = c2.NewRunner().Execute("crawl", Opts(), beforeQueue: _ => c2.Login.Ensure());
        Assert.Equal("completed", res.Status);
        Assert.Equal("interrupted", c2.Archive.RecentRuns().Single(r => r.Pid == 999_999).Status);
    }

    [Fact]
    public void The_hook_failing_stops_the_run_before_anything_else()
    {
        using var rig = new CrawlRig();
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        ctx.Queue.Add(Request.Topic(1), Priority.Topic);
        ctx.Raw.Connection.Exec("DROP TABLE responses"); // the raw store can't keep anything now
        var res = ctx.NewRunner().Execute("crawl", Opts());
        Assert.Equal("stopped", res.Status);
        Assert.Contains("could not be kept", res.Reason);
        Assert.Equal(QStatus.Pending, ctx.Queue.For(Request.Topic(1))!.Status);
    }

    [Fact]
    public void Moved_stub_redirect_hops_are_each_kept()
    {
        using var rig = new CrawlRig();
        rig.Forum.Routes[U(Request.Topic(10))] = _ => FakeForum.Redirect(U(Request.Topic(20)), 301);
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        ctx.Queue.Add(Request.Topic(10), Priority.Topic);
        var res = ctx.NewRunner().Execute("crawl", Opts());
        Assert.Equal("completed", res.Status);
        var rows = ctx.Raw.ForRun(res.RunId);
        Assert.Equal(["topic 10 301", "topic 20 200"], rows.Select(r => $"{r.Kind} {r.ReqId} {r.Status}"));
        Assert.Equal(2, ctx.Archive.Connection.Long("SELECT count(*) FROM fetch_log WHERE run_id = $r AND queue_id IS NOT NULL", ("$r", res.RunId)));
        Assert.Equal(HttpStatusCode.MovedPermanently, (HttpStatusCode)rows[0].Status);
    }
}
