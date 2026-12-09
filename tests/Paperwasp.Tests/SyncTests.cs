using System.Net;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;
using static Paperwasp.Tests.CliNetTests;

namespace Paperwasp.Tests;

/// <summary>
/// A forum that changes between syncs: boards hold topics newest first (a reply moves a topic to the front), topics
/// hold explicit msg ids (so posts can be deleted), bodies can be edited, topics can vanish (SMF's 404). Every page is
/// built on request from the current state.
/// </summary>
public sealed class SyncWorld
{
    public const string B = TestKit.Base;
    private static readonly ForumUrls Urls = new(B);
    public Dictionary<long, List<long>> Boards { get; } = [];
    public Dictionary<long, List<long>> Msgs { get; } = [];
    public Dictionary<long, string> Bodies { get; } = [];
    /// <summary>Attachment footers per msg (ExtractTests.Footer).</summary>
    public Dictionary<long, string> Footers { get; } = [];
    public HashSet<long> Gone { get; } = [];
    private long _nextMsg = 90_000_000; // msg ids only grow (SMF orders posts by them)

    public SyncWorld()
    {
        // board 3: 60 topics (2 listing pages); topic 3001 has 120 posts (3 pages); child board 25: 4 topics; board 1: 1 topic
        Boards[3] = Enumerable.Range(1, 60).Select(i => 3000L + i).ToList();
        Boards[25] = Enumerable.Range(1, 4).Select(i => 25000L + i).ToList();
        Boards[1] = [1001];
        foreach (var t in Boards.Values.SelectMany(x => x))
            Msgs[t] = Enumerable.Range(1, t == 3001 ? 120 : (int)(t % 3) + 1).Select(k => t * 1000 + k).ToList();
    }

    public long BoardOf(long topic) => Boards.First(kv => kv.Value.Contains(topic)).Key;
    private long Posts(long board) => Boards[board].Sum(t => (long)Msgs[t].Count);

    /// <summary>A new reply: the topic moves to the front of its board. Returns the msg id.</summary>
    public long Reply(long topic)
    {
        var m = ++_nextMsg;
        Msgs[topic].Add(m);
        var b = BoardOf(topic);
        Boards[b].Remove(topic);
        Boards[b].Insert(0, topic);
        return m;
    }

    public long NewTopic(long board, long id)
    {
        Msgs[id] = [++_nextMsg];
        Boards[board].Insert(0, id);
        return _nextMsg;
    }

    /// <summary>A topic deleted on the forum: off its listing, its pages answer SMF's 404.</summary>
    public void DeleteTopic(long topic)
    {
        Boards[BoardOf(topic)].Remove(topic);
        Gone.Add(topic);
    }

    public string Index() => SmfPages.BoardIndex([
        (1, "General", [
            new SmfPages.Brd(1, "News", Posts(1), Boards[1].Count),
            new SmfPages.Brd(3, "Pharmacology", Posts(3) + Posts(25), Boards[3].Count + Boards[25].Count)
                { Children = [new SmfPages.Child(25, "Toxicology", Boards[25].Count, Posts(25))] },
        ]),
        (2, "Archives", [new SmfPages.Brd(47, "Elsewhere", Redirect: true, Clicks: 5)]),
    ]);

    private string Listing(long board, long start)
    {
        var ts = Boards[board];
        start = Math.Min(start, Math.Max(0, (ts.Count - 1) / 50 * 50));
        var rows = ts.Skip((int)start).Take(50).Select(t => new SmfPages.Tpc(t, Msgs[t][0], Msgs[t][^1], $"Topic {t}") { Replies = Msgs[t].Count - 1 });
        var kids = board == 3 && start == 0 ? new[] { new SmfPages.Brd(25, "Toxicology", Posts(25), Boards[25].Count) } : null;
        return SmfPages.BoardPage(board, board switch { 3 => "Pharmacology", 25 => "Toxicology", _ => "News" }, rows, start, ts.Count, children: kids);
    }

    private string Topic(long id, long start)
    {
        var all = Msgs[id];
        start = Math.Min(start, (all.Count - 1) / 50 * 50);
        var page = all.Skip((int)start).Take(50).ToList();
        var bodies = page.Where(Bodies.ContainsKey).ToDictionary(m => m, m => Bodies[m]);
        var extras = page.Where(Footers.ContainsKey).ToDictionary(m => m, m => new SmfPages.PostExtra(Footer: Footers[m]));
        return SmfPages.TopicPage(id, $"Topic {id}", page, start, all.Count, bodies: bodies, boardId: BoardOf(id), extras: extras);
    }

    private string Feed() => SmfPages.Feed(Msgs.Where(kv => !Gone.Contains(kv.Key)).SelectMany(kv => kv.Value.Select(m => (m, kv.Key)))
        .OrderByDescending(x => x.m).Take(20).Select(x => (x.m, x.Key, BoardOf(x.Key), 5L, "2026-12-01 10:00:00")));

    public void Install(FakeForum forum)
    {
        forum.Routes[B] = _ => FakeForum.Html(200, Index());
        forum.Intercept = req =>
        {
            var url = req.RequestUri!.OriginalString;
            if (url == B || Urls.ParseCanonical(url) is not { } r) return null;
            switch (r.Kind)
            {
                case Kind.Board when Boards.ContainsKey(r.Id!.Value):
                    return FakeForum.Html(200, Listing(r.Id.Value, r.Start ?? 0));
                case Kind.Topic or Kind.TopicMsg when Gone.Contains(r.Id!.Value):
                    return FakeForum.Html(404, SmfPages.Frame(FakeForum.FatalError("The topic or board you are looking for appears to be either missing or off limits to you.")));
                case Kind.Topic when Msgs.ContainsKey(r.Id!.Value):
                    return FakeForum.Html(200, Topic(r.Id.Value, r.Start ?? 0));
                case Kind.TopicMsg when Msgs.ContainsKey(r.Id!.Value):
                    // SMF serves the aligned page holding msg M, or where it would be if it was deleted
                    var before = Msgs[r.Id.Value].Count(m => m < r.Msg!.Value);
                    return FakeForum.Html(200, Topic(r.Id.Value, before / 50 * 50));
                case Kind.Feed:
                    return FakeForum.Html(200, Feed(), "text/xml; charset=UTF-8");
                default:
                    return null;
            }
        };
    }
}

public class SyncTests
{
    private static string B => SyncWorld.B;

    /// <summary>Login, every listing, every topic page: a complete archive of the world, then a day passes.</summary>
    internal static (CrawlRig Rig, SyncWorld World) Crawled(Action<SyncWorld>? before = null)
    {
        var rig = new CrawlRig();
        var w = new SyncWorld();
        before?.Invoke(w);
        w.Install(rig.Forum);
        Assert.Equal(0, Run(rig, HostFor(rig), "login-test").Code);
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--listings").Code);
        var t = Run(rig, HostFor(rig), "crawl", "--topics");
        Assert.True(t.Code == 0, t.Out + t.Err);
        rig.Clock.Advance(TimeSpan.FromDays(1));
        rig.Forum.Requests.Clear();
        return (rig, w);
    }

    private static List<string> Urls(CrawlRig rig) => rig.Forum.Requests.Select(r => r.Url).ToList();

    private static SqliteRead Db(CrawlRig rig) => new(RunContext.ArchivePath(rig.Config));

    public sealed class SqliteRead(string path) : IDisposable
    {
        public Microsoft.Data.Sqlite.SqliteConnection C { get; } = Storage.Db.OpenReadOnly(path);
        public long L(string sql, params (string, object?)[] args) => C.Long(sql, args);
        public void Dispose() => C.Dispose();
    }

    private static (int Code, string Out, string Err) Sync(CrawlRig rig, params string[] args) =>
        Run(rig, HostFor(rig), ["sync", "--no-backup", .. args]);

    [Fact]
    public void Sync_waits_for_the_topic_crawl()
    {
        using var rig = new CrawlRig();
        new SyncWorld().Install(rig.Forum);
        Assert.Contains("No archive yet", Run(rig, HostFor(rig), "sync", "--dry-run").Err);
        Assert.Equal(0, Run(rig, HostFor(rig), "login-test").Code);
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--listings").Code);
        rig.Forum.Requests.Clear();
        Assert.Contains("hasn't completed yet", Run(rig, HostFor(rig), "sync", "--dry-run").Err);
        Assert.Empty(rig.Forum.Requests);
    }

    [Fact]
    public void Quiet_week_sends_the_index_the_feed_and_a_few_re_verify_pages_only()
    {
        var (rig, _) = Crawled();
        using var _r = rig;
        var dry = Sync(rig, "--dry-run");
        Assert.True(dry.Code == 0, dry.Out + dry.Err);
        Assert.Contains("full walk: no", dry.Out);
        Assert.Contains("boards: none changed", dry.Out);
        Assert.Contains("Dry run: nothing sent.", dry.Out);
        Assert.Empty(rig.Forum.Requests);

        var (code, output, err) = Sync(rig);
        Assert.True(code == 0, output + err);
        var urls = Urls(rig);
        Assert.Equal(B, urls[0]);                                   // the session check
        Assert.Contains(B + "?action=.xml;type=smf;sa=recent;limit=255", urls);
        Assert.DoesNotContain(urls, u => u.Contains("/board,", StringComparison.Ordinal));
        Assert.Equal(urls.Count, urls.Distinct().Count());
        Assert.Contains("feed: every recent post is archived", output);
        Assert.Contains("new: 0 topic(s), 0 post(s)", output);
        Assert.Contains("reconciliation: everything matches", string.Join("\n", rig.Lines));
    }

    [Fact]
    public void New_replies_and_topics_are_fetched_from_the_newest_known_post_onwards()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        var reply = w.Reply(3001);       // the long topic: its third page
        w.Reply(3040);
        w.NewTopic(25, 25099);

        var (code, output, err) = Sync(rig);
        Assert.True(code == 0, output + err);
        var urls = Urls(rig);
        Assert.Equal(urls.Count, urls.Distinct().Count()); // nothing twice in one sync
        // board 3 newest first: page 1 held changed topics, so page 2 too; then it stops (2 pages only here)
        Assert.Contains(B + "/board,3.0.html", urls);
        Assert.Contains(B + "/board,25.0.html", urls);
        Assert.DoesNotContain(B + "/board,1.0.html", urls);           // unchanged board
        // changed topics: from the page holding the newest archived post
        Assert.Contains(B + "/topic,3001.msg3001120.html", urls);
        Assert.DoesNotContain(B + "/topic,3001.100.html", urls); // the lookup served that page; nothing after it
        Assert.Contains("re-verify topic 3", output);              // ⌈pages / 26⌉ oldest-checked pages, whatever they hold
        Assert.Contains(B + "/topic,25099.0.html", urls);              // a new topic: all its pages
        using var db = Db(rig);
        Assert.Equal(1, db.L("SELECT count(*) FROM posts WHERE msg_id = $m", ("$m", reply)));
        Assert.Equal(1, db.L("SELECT count(*) FROM topics WHERE id = 25099"));
        Assert.Contains("new: 1 topic(s), 3 post(s)", output);
        Assert.Contains("feed: every recent post is archived", output);
        Assert.Equal(0, db.L("SELECT count(*) FROM posts WHERE missing_status IS NOT NULL"));
        Assert.Equal(0, Run(rig, HostFor(rig), "verify", "--no-hashes").Code);

        // a second sync right after: nothing changed, no listing at all
        rig.Forum.Requests.Clear();
        Assert.Equal(0, Sync(rig).Code);
        Assert.DoesNotContain(Urls(rig), u => u.Contains("/board,", StringComparison.Ordinal) || u.Contains(".msg", StringComparison.Ordinal));
    }

    [Fact]
    public void A_deleted_post_is_suspected_then_confirmed_by_the_next_sync()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        const long gone = 3001070; // page 2 of topic 3001
        w.Msgs[3001].Remove(gone);
        var (code, output, err) = Sync(rig);
        Assert.True(code == 0, output + err);
        // replies fell below the archived count: every page again
        Assert.Contains(B + "/topic,3001.0.html", Urls(rig));
        Assert.Contains(B + "/topic,3001.50.html", Urls(rig));
        using (var db = Db(rig))
        {
            Assert.Equal("suspected", db.C.Scalar("SELECT missing_status FROM posts WHERE msg_id = $m", ("$m", gone)));
            Assert.Equal(0, db.L("SELECT count(*) FROM posts WHERE missing_status IS NOT NULL AND msg_id <> $m", ("$m", gone)));
        }
        Assert.Contains("missing: post suspected 1", output);

        rig.Clock.Advance(TimeSpan.FromDays(7));
        rig.Forum.Requests.Clear();
        var dry = Sync(rig, "--dry-run");
        Assert.Contains("missing checks: 1 suspected post(s) in 1 topic(s)", dry.Out);
        (code, output, err) = Sync(rig);
        Assert.True(code == 0, output + err);
        Assert.Contains(B + "/topic,3001.msg3001070.html", Urls(rig)); // one lookup
        using (var db = Db(rig))
            Assert.Equal("confirmed", db.C.Scalar("SELECT missing_status FROM posts WHERE msg_id = $m", ("$m", gone)));
        Assert.Contains("missing: post confirmed 1", output);
    }

    [Fact]
    public void A_post_seen_again_reappears()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        const long msg = 3001070;
        w.Msgs[3001].Remove(msg);
        Assert.Equal(0, Sync(rig).Code);
        w.Msgs[3001].Insert(69, msg); // hidden for a while, then back
        rig.Clock.Advance(TimeSpan.FromDays(7));
        var (code, output, _) = Sync(rig);
        Assert.Equal(0, code);
        Assert.Contains("missing: post reappeared 1", output);
        using var db = Db(rig);
        Assert.Null(db.C.Scalar("SELECT missing_status FROM posts WHERE msg_id = $m", ("$m", msg)));
    }

    [Fact]
    public void Circuit_breaker_holds_a_run_that_would_mark_many_posts_missing_until_released()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        var removed = w.Msgs[3001].Skip(10).Take(60).ToList();
        w.Msgs[3001].RemoveAll(removed.Contains);
        var (code, output, err) = Sync(rig);
        Assert.Equal(3, code);
        Assert.Contains("circuit breaker", output + err);
        using (var db = Db(rig))
        {
            Assert.Equal(0, db.L("SELECT count(*) FROM posts WHERE missing_status IS NOT NULL"));
            Assert.Equal(1, db.L("SELECT count(*) FROM missing_holds"));
        }
        long run;
        using (var db = Db(rig)) run = db.L("SELECT run_id FROM missing_holds");

        var rel = Run(rig, HostFor(rig), "sync", "--release-hold", run.ToString(System.Globalization.CultureInfo.InvariantCulture));
        Assert.True(rel.Code == 0, rel.Out + rel.Err);
        using (var db = Db(rig))
        {
            Assert.Equal(60, db.L("SELECT count(*) FROM posts WHERE missing_status = 'suspected'"));
            Assert.Equal(0, db.L("SELECT count(*) FROM missing_holds"));
        }
    }

    [Fact]
    public void A_deleted_topic_is_suspected_by_a_full_walk_and_confirmed_by_its_404()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        w.DeleteTopic(25002);
        rig.Clock.Advance(TimeSpan.FromDays(29)); // a full walk is due every 4 weeks
        Assert.Contains("full walk: yes", Sync(rig, "--dry-run").Out);
        var (code, output, err) = Sync(rig);
        Assert.True(code == 0, output + err);
        using (var db = Db(rig)) Assert.Equal("suspected", db.C.Scalar("SELECT missing_status FROM topics WHERE id = 25002"));
        Assert.Contains("missing: topic suspected 1", output);
        // the walk is recorded: the next one is 4 weeks away
        rig.Clock.Advance(TimeSpan.FromDays(7));
        rig.Forum.Requests.Clear();
        (code, output, err) = Sync(rig);
        Assert.True(code == 0, output + err);
        Assert.Contains(B + "/topic,25002.0.html", Urls(rig));
        Assert.DoesNotContain(Urls(rig), u => u.EndsWith("/board,3.50.html", StringComparison.Ordinal));
        using (var db = Db(rig)) Assert.Equal("confirmed", db.C.Scalar("SELECT missing_status FROM topics WHERE id = 25002"));
    }

    [Fact]
    public void Re_verification_finds_a_silent_edit()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        w.Bodies[3002001] = "Body changed without an edit marker.";
        rig.Clock.Advance(TimeSpan.FromDays(7)); // every page holds posts from the last 4 weeks and was checked a week ago
        var (code, output, err) = Sync(rig);
        Assert.True(code == 0, output + err);
        Assert.Contains(B + "/topic,3002.0.html", Urls(rig));
        Assert.Contains("render 1", output);
        using var db = Db(rig);
        Assert.Equal(2, db.L("SELECT version FROM posts WHERE msg_id = 3002001"));
    }

    [Fact]
    public void An_interrupted_sync_resumes_without_refetching_and_blocks_crawls_meanwhile()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        w.Reply(3001);
        w.NewTopic(3, 3099);
        Assert.Equal(3, Sync(rig, "--max-pages", "2").Code);
        Assert.Contains("A sync was interrupted", Run(rig, HostFor(rig), "crawl", "--topics").Err);
        var (code, output, err) = Sync(rig);
        Assert.True(code == 0, output + err);
        var pages = Urls(rig).Where(u => u != B).ToList();
        Assert.Equal(pages.Count, pages.Distinct().Count());
        using var db = Db(rig);
        Assert.Equal(1, db.L("SELECT count(*) FROM topics WHERE id = 3099"));
        Assert.Null(db.C.Scalar("SELECT value FROM sync_state WHERE key = 'sync_since'"));
    }

    [Fact]
    public void Board_option_limits_the_sync_to_that_board()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        w.Reply(1001);
        w.Reply(25001);
        var (code, output, err) = Sync(rig, "--board", "25");
        Assert.True(code == 0, output + err);
        var urls = Urls(rig);
        Assert.Contains(B + "/board,25.0.html", urls);
        Assert.DoesNotContain(urls, u => u.Contains("board,1.", StringComparison.Ordinal) || u.Contains("topic,1001", StringComparison.Ordinal));
        Assert.DoesNotContain(urls, u => u.Contains("action=.xml", StringComparison.Ordinal)); // no feed for one board
        Assert.Contains("isn't on the board index", Sync(rig, "--board", "47", "--dry-run").Err);
    }

    [Fact]
    public void Scheduled_sync_runs_without_the_gate_backs_up_and_alerts_only_on_trouble()
    {
        var (rig, w) = Crawled();
        using var _r = rig;
        w.Reply(3005);
        var toasts = new List<string>();
        bool Toast(string t, string m) { toasts.Add(m); return true; }
        Assert.Equal(0, Paperwasp.Sync.ScheduledSync.Run(rig.Config, rig.Host, Toast));
        Assert.Empty(toasts);
        Assert.Single(Backups.List(rig.Config.Paths.BackupDir));
        Assert.True(Directory.GetFiles(RunContext.LogDir(rig.Config), "scheduled-*.txt").Length == 1);
        using (var db = Db(rig)) Assert.Equal(1, db.L("SELECT count(*) FROM crawl_runs WHERE kind = 'sync' AND status = 'completed'"));

        // a firewall page: the run stops and the owner is told
        rig.Forum.Routes[B] = _ => FakeForum.Html(403, "<html><body>Access denied</body></html>");
        Assert.Equal(3, Paperwasp.Sync.ScheduledSync.Run(rig.Config, rig.Host, Toast));
        Assert.Contains(toasts, t => t.StartsWith("Sync stopped", StringComparison.Ordinal));

        // at logon: stale after 14 days without a successful sync
        toasts.Clear();
        Assert.Equal(0, Paperwasp.Sync.ScheduledSync.Check(rig.Config, rig.Clock.UtcNow.AddDays(3), Toast));
        Assert.Equal(1, Paperwasp.Sync.ScheduledSync.Check(rig.Config, rig.Clock.UtcNow.AddDays(15), Toast));
        Assert.Contains("No successful sync for 15 days", toasts.Single());
    }

    [Fact]
    public void Scheduled_sync_refuses_before_the_crawl_and_while_another_run_holds_the_lock()
    {
        using var rig = new CrawlRig();
        new SyncWorld().Install(rig.Forum);
        Assert.Equal(0, Run(rig, HostFor(rig), "login-test").Code);
        var toasts = new List<string>();
        Assert.Equal(1, Paperwasp.Sync.ScheduledSync.Run(rig.Config, rig.Host, (_, m) => { toasts.Add(m); return true; }));
        Assert.Contains("hasn't completed yet", toasts.Single());
        Assert.Equal(0, Paperwasp.Sync.ScheduledSync.Check(rig.Config, rig.Clock.UtcNow.AddDays(60), (_, _) => true)); // crawl not done: no nagging
    }

    [Fact]
    public void Schedule_command_builds_the_task_script_call_and_toasts_escape_quotes()
    {
        using var rig = new CrawlRig();
        var (code, output, err) = Run(rig, HostFor(rig), "schedule", "install", "--day", "Monday", "--at", "09:30", "--no-wake", "--dry-run");
        Assert.True(code == 0, output + err);
        Assert.Contains("Register-ScheduledTask -TaskName 'Paperwasp sync'", output);
        Assert.Contains("--scheduled-sync --config", output);
        Assert.Contains("--scheduled-sync --check --config", output);
        Assert.Contains("-DaysOfWeek Monday", output);
        Assert.Contains("'09:30'", output);
        Assert.Contains("--no-wake", output);
        Assert.Contains("Dry run: nothing changed.", output);
        Assert.Equal(2, Run(rig, HostFor(rig), "schedule", "install", "--at", "25:00", "--dry-run").Code);
        Assert.Equal(2, Run(rig, HostFor(rig), "schedule").Code);
        var script = Notify.Script("Paperwasp sync", "it's 'quoted'\nand split");
        Assert.Contains("'it''s ''quoted'' and split'", script);
    }

    [Fact]
    public void Backups_keep_the_newest_and_one_per_month()
    {
        var all = new List<BackupInfo>();
        var t = new DateTime(2026, 1, 4, 10, 0, 0, DateTimeKind.Utc);
        for (var i = 0; i < 40; i++) all.Add(new BackupInfo($"b{i}", t.AddDays(7 * i), 1, true));
        all.Add(new BackupInfo("partial", t.AddDays(300), 1, false));
        var keep = Backups.Keep(all, weekly: 8, monthly: 6);
        Assert.Equal(8 + 3, keep.Count); // the 8 newest span Aug-Oct; May, June and July each keep their newest
        Assert.Contains("b39", keep);
        Assert.DoesNotContain("partial", keep);
        Assert.DoesNotContain("b0", keep);
    }

    [Fact]
    public void Backup_command_copies_both_stores_and_lists_them()
    {
        var (rig, _) = Crawled();
        using var _r = rig;
        var (code, output, err) = Run(rig, HostFor(rig), "backup");
        Assert.True(code == 0, output + err);
        Assert.Contains("quick_check ok", output);
        var list = Run(rig, HostFor(rig), "backup", "--list");
        Assert.Contains("kept", list.Out);
        Assert.Empty(rig.Forum.Requests);
    }
}
