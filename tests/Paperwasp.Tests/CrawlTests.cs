using Paperwasp.Crawl;
using Paperwasp.Storage;
using static Paperwasp.Tests.CliNetTests;

namespace Paperwasp.Tests;

/// <summary>
/// A consistent little forum for crawl tests: board 3 with child board 25 (and board 1, not crawled). Topic t has
/// msgs t*1000+1 .. t*1000+replies+1. Every page is a route on the fake forum.
/// </summary>
public sealed class CrawlWorld
{
    public const string B = TestKit.Base;
    public Dictionary<long, List<(long Id, long Replies)>> Boards { get; } = [];

    public CrawlWorld()
    {
        // board 3: 120 topics (3 listing pages); topic 3001 has 120 replies (3 pages), 3002 has 49 (1 page), 3003 has 50 (2 pages)
        Boards[3] = Enumerable.Range(1, 120).Select(i => (3000L + i, i switch { 1 => 120L, 2 => 49L, 3 => 50L, _ => (long)(i % 4) })).ToList();
        Boards[25] = Enumerable.Range(1, 10).Select(i => (25000L + i, (long)i)).ToList();
        Boards[1] = [(1001, 0)];
    }

    public static long Posts(IEnumerable<(long Id, long Replies)> ts) => ts.Sum(t => t.Replies + 1);

    public string Index() => SmfPages.BoardIndex([
        (1, "General", [
            new SmfPages.Brd(1, "News", Posts(Boards[1]), Boards[1].Count),
            new SmfPages.Brd(3, "Pharmacology", Posts(Boards[3]) + Posts(Boards[25]), Boards[3].Count + Boards[25].Count)
                { Children = [new SmfPages.Child(25, "Toxicology", Boards[25].Count, Posts(Boards[25]))] },
        ]),
        (2, "Archives", [new SmfPages.Brd(47, "Elsewhere", Redirect: true, Clicks: 5)]),
    ]);

    public string Listing(long board, long start)
    {
        var ts = Boards[board];
        var rows = ts.Skip((int)start).Take(50).Select(t => new SmfPages.Tpc(t.Id, t.Id * 1000 + 1, t.Id * 1000 + t.Replies + 1, $"Topic {t.Id}") { Replies = t.Replies });
        var kids = board == 3 && start == 0 ? new[] { new SmfPages.Brd(25, "Toxicology", Posts(Boards[25]), Boards[25].Count) } : null;
        return SmfPages.BoardPage(board, board == 3 ? "Pharmacology" : "Toxicology", rows, start, ts.Count, children: kids);
    }

    public string Topic(long id, long replies, long start)
    {
        var msgs = Enumerable.Range(1, (int)replies + 1).Select(k => id * 1000 + k).Skip((int)start).Take(50).ToList();
        return SmfPages.TopicPage(id, $"Topic {id}", msgs, start, replies + 1);
    }

    /// <summary>Every page as a route. Returns the number of listing and topic pages.</summary>
    public (int Listings, int TopicPages) Install(FakeForum forum)
    {
        forum.Routes[B] = _ => FakeForum.Html(200, Index());
        int l = 0, tp = 0;
        foreach (var (board, ts) in Boards)
        {
            for (var s = 0; s < Math.Max(1, ts.Count); s += 50)
            {
                var start = s;
                forum.Routes[$"{B}/board,{board}.{start}.html"] = _ => FakeForum.Html(200, Listing(board, start));
                if (board != 1) l++;
            }
            foreach (var (id, replies) in ts)
                for (var s = 0L; s < replies + 1; s += 50)
                {
                    var start = s;
                    forum.Routes[$"{B}/topic,{id}.{start}.html"] = _ => FakeForum.Html(200, Topic(id, replies, start));
                    if (board != 1) tp++;
                }
        }
        return (l, tp);
    }
}

public class CrawlTests
{
    private static (CrawlRig Rig, int Listings, int TopicPages) World()
    {
        var rig = new CrawlRig();
        var (l, tp) = new CrawlWorld().Install(rig.Forum);
        Assert.Equal(0, Run(rig, HostFor(rig), "login-test").Code); // stores the board index the plan is made from
        rig.Forum.Requests.Clear();
        return (rig, l, tp);
    }

    [Fact]
    public void Plan_counts_children_and_refuses_redirect_and_unknown_boards()
    {
        var w = new CrawlWorld();
        var idx = Parsers.BoardIndexParser.Parse(w.Index());
        var plan = BoardCrawl.Plan(idx, [3], children: true, 50);
        Assert.Equal([3L, 25], plan.Boards.Select(b => b.Id));
        Assert.Equal(3 + 1, plan.ListingPages);
        Assert.Equal(130, plan.Topics);
        Assert.Single(BoardCrawl.Plan(idx, [3], children: false, 50).Boards);
        Assert.Throws<ArgumentException>(() => BoardCrawl.Plan(idx, [47], true, 50));
        Assert.Throws<ArgumentException>(() => BoardCrawl.Plan(idx, [99], true, 50));
    }

    [Fact]
    public void Dry_run_shows_the_plan_and_sends_nothing()
    {
        var (rig, listings, pages) = World();
        using var _ = rig;
        var (code, output, _) = Run(rig, HostFor(rig), "crawl", "--board", "3", "--dry-run");
        Assert.Equal(0, code);
        Assert.Contains("board 3 Pharmacology: 120 topics", output);
        Assert.Contains("board 25 Toxicology (child of 3): 10 topics, 65 posts -> 1 listing page(s)", output);
        Assert.Contains("/board,3.0.html .. " + CrawlWorld.B + "/board,3.100.html", output);
        Assert.Contains("between 130 and", output);
        Assert.Contains("Dry run: nothing sent.", output);
        Assert.Empty(rig.Forum.Requests);
        Assert.Equal(4, listings);
        Assert.True(pages > 130);
    }

    [Fact]
    public void Pilot_crawl_fetches_every_listing_and_topic_page_once_and_reconciles()
    {
        var (rig, listings, pages) = World();
        using var _ = rig;
        var (code, output, err) = Run(rig, HostFor(rig), "crawl", "--board", "3");
        Assert.True(code == 0, output + err);
        var urls = rig.Forum.Requests.Select(r => r.Url).ToList();
        Assert.Equal(1 + listings + pages, urls.Count); // saved session check + every page once
        Assert.Equal(urls.Count, urls.Distinct().Count()); // nothing fetched twice
        Assert.DoesNotContain(urls, u => u.Contains("board,1.", StringComparison.Ordinal) || u.Contains("board,47", StringComparison.Ordinal));
        // all listings before any topic page, and each topic's pages back to back
        var firstTopic = urls.FindIndex(u => u.Contains("/topic,", StringComparison.Ordinal));
        Assert.True(urls.FindLastIndex(u => u.Contains("/board,", StringComparison.Ordinal)) < firstTopic);
        var i3001 = urls.FindIndex(u => u.EndsWith("/topic,3001.0.html", StringComparison.Ordinal));
        Assert.EndsWith("/topic,3001.50.html", urls[i3001 + 1]);
        Assert.EndsWith("/topic,3001.100.html", urls[i3001 + 2]);
        Assert.Contains("ok   board 3 Pharmacology: 120 topics listed (index 120)", output);
        Assert.Contains("ok   board 25 Toxicology: 10 topics listed (index 10), 65 posts", output);
        Assert.DoesNotContain("WARN", output);
        Assert.Contains("completed", output);

        // offline reconciliation: same lines, no request
        rig.Forum.Requests.Clear();
        var rec = Run(rig, HostFor(rig), "crawl", "--board", "3", "--reconcile");
        Assert.Equal(0, rec.Code);
        Assert.Contains("ok   board 25 Toxicology: 10 topics listed (index 10), 65 posts", rec.Out);
        Assert.Empty(rig.Forum.Requests);

        // run again: nothing left, only the session check
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--board", "3").Code);
        Assert.Single(rig.Forum.Requests);
    }

    [Fact]
    public void Max_pages_stops_and_the_next_run_resumes_without_refetching()
    {
        var (rig, listings, pages) = World();
        using var _ = rig;
        var first = Run(rig, HostFor(rig), "crawl", "--board", "3", "--max-pages", "10");
        Assert.Equal(3, first.Code);
        Assert.Contains("page limit of 10 reached", first.Out);
        var second = Run(rig, HostFor(rig), "crawl", "--board", "3");
        Assert.Equal(0, second.Code);
        var pageUrls = rig.Forum.Requests.Select(r => r.Url).Where(u => u != CrawlWorld.B).ToList();
        Assert.Equal(listings + pages, pageUrls.Count);
        Assert.Equal(pageUrls.Count, pageUrls.Distinct().Count());
    }

    [Fact]
    public void Pilot_stops_at_the_first_unexpected_page_and_keeps_it()
    {
        var (rig, _, _) = World();
        using var _r = rig;
        rig.Forum.Routes[CrawlWorld.B + "/topic,3005.0.html"] = _ => FakeForum.MemberPage("<div id=\"forumposts\"></div>");
        var (code, output, _) = Run(rig, HostFor(rig), "crawl", "--board", "3");
        Assert.Equal(3, code);
        Assert.Contains("stopping at the first unexpected page (pilot)", output);
        Assert.Contains("Diagnostic copy:", output);
        using var archive = new Archive(RunContext.ArchivePath(rig.Config));
        Assert.Equal(1, new WorkQueue(archive, new Net.ForumUrls(TestKit.Base)).Counts()[QStatus.ParseFailed]);
    }

    [Fact]
    public void Listings_dry_run_covers_every_board_but_redirects()
    {
        var (rig, _, _) = World();
        using var _r = rig;
        var (code, output, _) = Run(rig, HostFor(rig), "crawl", "--listings", "--dry-run");
        Assert.Equal(0, code);
        Assert.Contains("board 1 News: 1 topics -> 1 page(s)", output);
        Assert.Contains("board 3 Pharmacology: 120 topics -> 3 page(s)", output);
        Assert.Contains("board 25 Toxicology (child of 3): 10 topics -> 1 page(s)", output);
        Assert.DoesNotContain("board 47", output);
        Assert.Contains("3 boards, 5 listing pages (+ up to 3", output);
        Assert.Contains("At most 13 requests", output); // session check (+4 for a login) + 5 pages + 3 growth
        Assert.Empty(rig.Forum.Requests);
    }

    [Fact]
    public void Listings_walk_refetches_every_listing_once_no_topics_and_counts_topic_pages()
    {
        var (rig, listings, pages) = World();
        using var _r = rig;
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--board", "3").Code); // the pilot: board 3 + 25 listings already done
        rig.Clock.Advance(TimeSpan.FromHours(1));
        rig.Forum.Requests.Clear();

        var first = Run(rig, HostFor(rig), "crawl", "--listings", "--max-pages", "2");
        Assert.Equal(3, first.Code);
        Assert.Contains("continues the walk begun", Run(rig, HostFor(rig), "crawl", "--listings", "--dry-run").Out);
        var (code, output, err) = Run(rig, HostFor(rig), "crawl", "--listings"); // resumes the same walk
        Assert.True(code == 0, output + err);
        var urls = rig.Forum.Requests.Select(r => r.Url).Where(u => u != CrawlWorld.B).ToList();
        Assert.Equal(listings + 1, urls.Count); // boards 3 and 25 again, plus board 1; each page once across both runs
        Assert.Equal(urls.Count, urls.Distinct().Count());
        Assert.DoesNotContain(urls, u => u.Contains("/topic,", StringComparison.Ordinal));
        Assert.Contains("ok   board 3 Pharmacology: 3 of 3 listing page(s), 120 topics (index 120)", output);
        Assert.Contains($"exact topic pages: {pages + 1:N0}", output); // board 1's single topic too

        // offline: the same report
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--listings", "--reconcile").Code);
    }

    [Fact]
    public void Listings_walk_waits_for_other_pending_work()
    {
        var (rig, _, _) = World();
        using var _r = rig;
        Assert.Equal(3, Run(rig, HostFor(rig), "crawl", "--board", "3", "--max-pages", "6").Code); // topic pages left pending
        rig.Forum.Requests.Clear();
        var (code, _, err) = Run(rig, HostFor(rig), "crawl", "--listings");
        Assert.Equal(1, code);
        Assert.Contains("still pending from an earlier crawl", err);
        Assert.Empty(rig.Forum.Requests);
    }

    /// <summary>The pilot (boards 3 + 25), an hour later a listings walk in which topic 3002 has grown to 60 replies.</summary>
    private static (CrawlRig Rig, CrawlWorld World) AfterListings()
    {
        var (rig, _, _) = World();
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--board", "3").Code);
        rig.Clock.Advance(TimeSpan.FromHours(1));
        var w = new CrawlWorld();
        w.Boards[3][1] = (3002, 60); // two pages now
        w.Install(rig.Forum);
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--listings").Code);
        rig.Forum.Requests.Clear();
        return (rig, w);
    }

    [Fact]
    public void Topic_crawl_fetches_only_what_is_new_or_changed_since_the_pilot()
    {
        var (rig, _) = AfterListings();
        using var _r = rig;
        var dry = Run(rig, HostFor(rig), "crawl", "--topics", "--dry-run");
        Assert.Equal(0, dry.Code);
        Assert.Contains("131 listed topics", dry.Out);
        Assert.True(dry.Out.Contains("to fetch: 3 page(s): 2 new, 1 again (1 topic(s) changed", StringComparison.Ordinal), dry.Out);
        Assert.Contains("About 4 requests", dry.Out); // saved session check + 3 pages
        Assert.Empty(rig.Forum.Requests);

        var (code, output, err) = Run(rig, HostFor(rig), "crawl", "--topics");
        Assert.True(code == 0, output + err);
        var urls = rig.Forum.Requests.Select(r => r.Url).Where(u => u != CrawlWorld.B).ToList();
        Assert.Equal([CrawlWorld.B + "/topic,1001.0.html", CrawlWorld.B + "/topic,3002.0.html", CrawlWorld.B + "/topic,3002.50.html"], urls);
        Assert.Contains("Topic pages done", output);

        // everything stored and current: nothing to send at all
        rig.Forum.Requests.Clear();
        var again = Run(rig, HostFor(rig), "crawl", "--topics");
        Assert.Equal(0, again.Code);
        Assert.Contains("nothing to fetch", again.Out);
        Assert.Empty(rig.Forum.Requests);

        // every board reconciles from the stored pages, offline
        var rec = Run(rig, HostFor(rig), "crawl", "--topics", "--reconcile");
        Assert.True(rec.Code == 0, rec.Out);
        Assert.True(rec.Out.Contains("ok   board 3 Pharmacology: 120 topics listed (index 120)", StringComparison.Ordinal), rec.Out);
        Assert.DoesNotContain("WARN", rec.Out);
        Assert.Empty(rig.Forum.Requests);
    }

    [Fact]
    public void Topic_crawl_resumes_after_a_stop_without_refetching()
    {
        var (rig, _) = AfterListings();
        using var _r = rig;
        // forget the pilot's pages so the whole crawl is new
        using (var c = Db.Open(RunContext.ArchivePath(rig.Config))) c.Exec("DELETE FROM work_queue WHERE kind = 'topic'");
        Assert.Equal(3, Run(rig, HostFor(rig), "crawl", "--topics", "--max-pages", "20").Code);
        Assert.Contains("still queued from an earlier run", Run(rig, HostFor(rig), "crawl", "--topics", "--dry-run").Out);
        var (code, output, err) = Run(rig, HostFor(rig), "crawl", "--topics");
        Assert.True(code == 0, output + err);
        var urls = rig.Forum.Requests.Select(r => r.Url).Where(u => u.Contains("/topic,", StringComparison.Ordinal)).ToList();
        Assert.Equal(urls.Count, urls.Distinct().Count());
        Assert.Equal(1 + 120 + 10 + 4, urls.Count); // board 1's topic, every topic once, plus 3001's 2 more pages, 3002's and 3003's second
    }

    [Fact]
    public void Topic_and_member_crawls_wait_for_their_inputs()
    {
        var (rig, _, _) = World();
        using var _r = rig;
        Assert.Contains("run paperwasp crawl --listings first", Run(rig, HostFor(rig), "crawl", "--topics", "--dry-run").Err);
        Assert.Equal(3, Run(rig, HostFor(rig), "crawl", "--listings", "--max-pages", "1").Code);
        rig.Forum.Requests.Clear();
        Assert.Contains("unfinished listings walk", Run(rig, HostFor(rig), "crawl", "--topics").Err);
        Assert.Contains("finish paperwasp crawl --topics first", Run(rig, HostFor(rig), "crawl", "--members").Err);
        Assert.Contains("use one of", Run(rig, HostFor(rig), "crawl", "--topics", "--members").Err);
        Assert.Empty(rig.Forum.Requests);
    }

    [Fact]
    public void Member_crawl_walks_the_list_fetches_posters_profiles_and_their_forum_avatar_once()
    {
        var (rig, _) = AfterListings();
        using var _r = rig;
        // before the topic crawl most posters aren't known: refused (the dry run says why)
        Assert.Contains("Not yet: the topic crawl isn't finished (3 topic page(s) to go)", Run(rig, HostFor(rig), "crawl", "--members").Err);
        Assert.Contains("WARN the topic crawl isn't finished", Run(rig, HostFor(rig), "crawl", "--members", "--dry-run").Out);
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--topics").Code);
        var B = CrawlWorld.B;
        var rows = Enumerable.Range(1, 60).Select(i => ((long)i, $"m{i:D2}", "Newbie", "2020-01-01", (long)i)).ToList();
        rig.Forum.Routes[B + "?action=mlist;sort=real_name;start=0"] = _ => FakeForum.Html(200, SmfPages.MemberList(rows.Take(50), 0, total: 60));
        rig.Forum.Routes[B + "?action=mlist;sort=real_name;start=50"] = _ => FakeForum.Html(200, SmfPages.MemberList(rows.Skip(50), 50, total: 60));
        // the poster's avatar given in its http, bare-host form: normalised to the canonical URL
        rig.Forum.Routes[B + "?action=profile;u=5"] = _ => FakeForum.Html(200, SmfPages.Profile(5, "Someone", avatar: "http://forum.test/talk/custom_avatar/avatar_5_1.png"));
        rig.Forum.Routes["https://www.forum.test/talk/custom_avatar/avatar_5_1.png"] = _ => FakeForum.Html(200, "PNG", "image/png");
        rig.Forum.Requests.Clear();

        var dry = Run(rig, HostFor(rig), "crawl", "--members", "--dry-run");
        Assert.Equal(0, dry.Code);
        Assert.Contains("profiles: 1 members have posted; 0 done, 1 to fetch", dry.Out);
        Assert.Empty(rig.Forum.Requests);

        var (code, output, err) = Run(rig, HostFor(rig), "crawl", "--members");
        Assert.True(code == 0, output + err);
        var urls = rig.Forum.Requests.Select(r => r.Url).Where(u => u != B).ToList();
        Assert.Equal([B + "?action=mlist;sort=real_name;start=0", B + "?action=mlist;sort=real_name;start=50",
            B + "?action=profile;u=5", "https://www.forum.test/talk/custom_avatar/avatar_5_1.png"], urls);
        Assert.Contains("Members step done", output);
        using var c = Db.OpenReadOnly(RunContext.ArchivePath(rig.Config));
        Assert.Equal(60, c.Long("SELECT count(*) FROM members WHERE listed_raw_id IS NOT NULL"));
        Assert.Equal(1, c.Long("SELECT count(*) FROM member_profiles"));
        Assert.Equal(1, c.Long("SELECT count(*) FROM avatars WHERE status = 'ok'"));

        // again: profiles done, nothing but the session check and the list's ... nothing queued
        rig.Forum.Requests.Clear();
        Assert.Contains("0 to fetch", Run(rig, HostFor(rig), "crawl", "--members", "--dry-run").Out);
    }

    [Fact]
    public void Stats_describe_the_crawl_and_the_archive_offline()
    {
        var (rig, _) = AfterListings();
        using var _r = rig;
        Assert.Equal(0, Run(rig, HostFor(rig), "crawl", "--topics").Code);
        rig.Forum.Requests.Clear();
        var (code, output, err) = Run(rig, HostFor(rig), "stats");
        Assert.True(code == 0, output + err);
        foreach (var section in new[] { "Overview", "Crawl progress", "Runs", "Requests by page type", "Statuses and classes", "Response times",
                     "When", "From the logs", "Work queue", "Raw store", "Boards", "Topics", "Posts", "Versions", "Quotes, links", "Attachments",
                     "Members", "Disk" })
            Assert.True(output.Contains("== " + section, StringComparison.Ordinal), section + "\n" + output);
        Assert.Contains("topic pages", output);
        Assert.Contains("100.0%", output);                   // every topic page fetched
        Assert.Contains("crawl-topics", output);              // the runs table
        Assert.Contains("Posts by year:", output);
        Assert.Empty(rig.Forum.Requests);                     // offline

        var one = Run(rig, HostFor(rig), "stats", "--section", "raw");
        Assert.Contains("== Raw store", one.Out);
        Assert.DoesNotContain("== Boards", one.Out);
        Assert.Equal(1, Run(rig, HostFor(rig), "stats", "--section", "nonsense").Code);
    }

    [Fact]
    public void Stats_bars_tables_and_percentiles()
    {
        Assert.Equal("████····", Paperwasp.Checks.Stats.Bar(5, 10, 8));
        Assert.Equal("▏·······", Paperwasp.Checks.Stats.Bar(0.01, 10, 8)); // a little still shows
        Assert.Equal("········", Paperwasp.Checks.Stats.Bar(0, 10, 8));
        Assert.Equal(2.5, Paperwasp.Checks.Stats.Percentile([1, 2, 3, 4], 0.5));
        var t = Paperwasp.Checks.Stats.Table(["a", "n"], [["x", "1"], ["long", "1,000"]]);
        Assert.Equal(["  a         n", "  ────  ─────", "  x         1", "  long  1,000"], t);
        Assert.Equal("1.5 MB", Paperwasp.Checks.Stats.Size(1.5 * 1048576));
    }

    [Fact]
    public void Off_site_and_odd_avatar_urls_are_never_queued()
    {
        var urls = new Net.ForumUrls(TestKit.Base);
        Assert.Equal("https://www.forum.test/talk/avatars/set/a.gif", ProfileHandler.AvatarRequest(urls, "/talk/avatars/set/a.gif")!.Url);
        Assert.Equal("https://www.forum.test/talk/custom_avatar/x_1.png", ProfileHandler.AvatarRequest(urls, "//www.forum.test/talk/custom_avatar/x_1.png")!.Url);
        Assert.Null(ProfileHandler.AvatarRequest(urls, "https://secure.gravatar.com/avatar/abc?s=96"));
        Assert.Null(ProfileHandler.AvatarRequest(urls, "https://www.forum.test/talk/index.php?action=dlattach;attach=1"));
        Assert.Null(ProfileHandler.AvatarRequest(urls, "https://www.forum.test/talk/custom_avatar/../x.png"));
        Assert.Null(ProfileHandler.AvatarRequest(urls, null));
    }

    [Fact]
    public void Refuses_redirect_boards_and_needs_a_stored_index()
    {
        using var fresh = new CrawlRig();
        Assert.Contains("run paperwasp recon first", Run(fresh, HostFor(fresh), "crawl", "--board", "3", "--dry-run").Err);
        var (rig, _, _) = World();
        using var _r = rig;
        Assert.Contains("redirect board", Run(rig, HostFor(rig), "crawl", "--board", "47", "--dry-run").Err);
        Assert.Contains("isn't on the stored board index", Run(rig, HostFor(rig), "crawl", "--board", "99").Err);
        Assert.Empty(rig.Forum.Requests);
    }
}
