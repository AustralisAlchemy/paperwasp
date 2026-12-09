using System.Security.Cryptography;
using Paperwasp.Checks;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Tests;

public class ParseCheckTests
{
    [Fact]
    public void Recon_report_counts_subtract_children()
    {
        var counts = ReconReport.Counts(BoardIndexParser.Parse(SmfPages.SampleIndex()));
        var b3 = counts.Single(c => c.BoardId == 3);
        Assert.Equal((259L, 2217L, 269L, 2257L), (b3.Topics, b3.Posts, b3.IndexTopics, b3.IndexPosts));
        Assert.Equal(3L, counts.Single(c => c.BoardId == 25).ParentId);
        Assert.True(counts.Single(c => c.BoardId == 47).IsRedirect);
        Assert.Equal(2 + 6 + 1, ReconReport.ListingPages(counts, 50)); // 56, 259, 10 topics; the redirect board never
    }

    [Fact]
    public void Runner_marks_a_page_failing_its_structure_check_parse_failed()
    {
        using var rig = new CrawlRig();
        rig.Forum.Routes[TestKit.Base + "/topic,370.0.html"] = _ => FakeForum.MemberPage("<div id=\"forumposts\"></div>");
        using var ctx = rig.Open();
        ctx.Login.Ensure();
        ctx.Queue.Add(Request.Topic(369), 50, "topic:369");
        ctx.Queue.Add(Request.Topic(370), 50, "topic:370");
        var res = ctx.NewRunner().Execute("test", new RunnerOptions { Checks = ctx.Validate.For, KeepAwake = false });
        Assert.Equal(1, res.Outcomes[QStatus.Done]);
        Assert.Equal(1, res.Outcomes[QStatus.ParseFailed]);
    }

    [Fact]
    public void Parse_check_reads_a_store_without_writing_to_it()
    {
        using var rig = new CrawlRig();
        rig.Forum.Routes[TestKit.Base + "/topic,370.0.html"] = _ => FakeForum.MemberPage("<div id=\"forumposts\"></div>");
        using (var ctx = rig.Open())
        {
            ctx.Login.Ensure(); // board index
            ctx.Fetcher.Policy.AllowTopicMsg = true; // as recon does for pasted .msgM pages
            foreach (var r in new[] { Request.Topic(369), Request.Topic(370), Request.Board(3), Request.Profile(42), Request.MemberList(), Request.Feed(), Request.TopicMsg(5, 502) })
                ctx.Fetcher.Fetch(r); // no check at fetch time: parse-check re-decides from the stored page
        }
        var path = RunContext.RawPath(rig.Config);
        var before = SHA256.HashData(File.ReadAllBytes(path));
        ParseCheckResult res;
        using (var raw = RawStore.OpenReadOnly(path))
        {
            res = ParseCheck.Run(raw, new Validate(rig.Config), rig.Config.Forum.MemberId);
        }
        Assert.Equal(before, SHA256.HashData(File.ReadAllBytes(path)));
        Assert.Equal((1, 0), res.ByKind["board_index"]);
        Assert.Equal((1, 1), res.ByKind["topic"]);
        Assert.Equal((1, 0), res.ByKind["topic_msg"]);
        Assert.Equal((1, 0), res.ByKind["board"]);
        Assert.Equal((1, 0), res.ByKind["profile"]);
        Assert.Equal((1, 0), res.ByKind["member_list"]);
        Assert.Equal((1, 0), res.ByKind["feed"]);
        Assert.Single(res.Problems);
        Assert.Contains("topic 370", res.Problems[0]);
    }

    /// <summary>
    /// Real stored pages (never in git): set PAPERWASP_REAL_RAW to a raw store (e.g. a copy of the first build's) to run.
    /// Every stored page must pass, and the newest board index must show the forum's known shape.
    /// </summary>
    [Fact]
    public void Real_stored_pages_pass_when_available()
    {
        var path = Environment.GetEnvironmentVariable("PAPERWASP_REAL_RAW");
        if (string.IsNullOrEmpty(path) || !File.Exists(path)) return;
        var realUrl = Environment.GetEnvironmentVariable("PAPERWASP_REAL_URL") ?? "https://forum.example.org/index.php";
        var cfg = TestKit.Config(c => c.Forum.BaseUrl = realUrl);
        using var raw = RawStore.OpenReadOnly(path);
        var res = ParseCheck.Run(raw, new Validate(cfg), cfg.Forum.MemberId);
        Assert.Empty(res.Problems);
        var posts = ParseCheck.Posts(raw, new PostsParser(cfg.Forum.BaseUrl, TimeParser.For(cfg)), cfg.Forum.MemberId);
        Assert.Empty(posts.Problems);
        var bi = raw.Iterate(kinds: ["board_index"], classes: ["valid"]).Last(s => s.Status == 200);
        var idx = BoardIndexParser.Parse(raw.Text(bi));
        var counts = ReconReport.Counts(idx);
        Assert.Equal([1L, 2, 5, 6, 7], idx.Categories.Select(c => c.CategoryId).Order());
        Assert.Equal(29, idx.AllBoards.Count());
        Assert.Equal([47L, 48], counts.Where(c => c.IsRedirect).Select(c => c.BoardId).Order());
        Assert.Equal([11L, 14, 25], counts.Where(c => c.ParentId is not null).Select(c => c.BoardId).Order());
        var feed = raw.Iterate(kinds: ["feed"], classes: ["valid"]).Last();
        Assert.Equal(255, FeedParser.Parse(raw.Text(feed)).Count);
        var lines = ReconReport.Build(cfg, [bi, feed], raw.Text);
        Assert.Contains(lines, l => l.Contains("Last-post times: ", StringComparison.Ordinal) && !l.Contains(" 0 of", StringComparison.Ordinal));
        Assert.DoesNotContain(lines, l => l.Contains("UNEXPECTED", StringComparison.Ordinal) || l.Contains("not understood", StringComparison.Ordinal));
    }
}
