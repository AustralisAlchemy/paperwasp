using System.Text;
using Paperwasp.Checks;
using Paperwasp.Extract;
using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

public class BodyParserTests
{
    private const string B = TestKit.Base;
    private static readonly DateTimeOffset Date = new(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);
    private static readonly BodyParser P = new(B, new TimeParser("UTC", "%d %B %Y, %H:%M:%S"));

    [Fact]
    public void Stray_angle_brackets_stay_text_and_text_has_lines_smileys_and_images()
    {
        var b = P.Parse(1, "Hi <HUGS> there <<<<<<very happy<br />line 2 <img src=\"x.gif\" alt=\":D\" class=\"smiley\"> <img src=\"https://e.org/a.png\"><div>block</div>after", Date);
        Assert.Equal("Hi <HUGS> there <<<<<<very happy\nline 2 :D [image]\nblock\nafter", b.Text);
        Assert.Equal([new Media(1, "image", "https://e.org/a.png")], b.Media);
    }

    [Fact]
    public void Quotes_with_msg_links_times_profiles_and_plain_headers()
    {
        var body = $"""
            <blockquote class="bbc_standard_quote"><cite><a href="{B}/topic,1236.msg14016.html#msg14016">Quote from: jon on 05 August 2010, 04:48:31</a></cite>outer
            <blockquote class="bbc_alternate_quote"><cite><a href="{B}?action=profile;u=9">Quote from: Ann on Today at 09:00:00</a></cite>inner</blockquote></blockquote>
            <blockquote class="bbc_standard_quote"><cite>Quote</cite>anon</blockquote>
            <blockquote class="bbc_standard_quote"><cite>Quote from: Erny</cite>x</blockquote>
            <blockquote title="Quoted text">hive</blockquote>reply text
            """;
        var b = P.Parse(2, body, Date);
        Assert.Equal(5, b.Quotes.Count);
        var q1 = b.Quotes[0];
        Assert.Equal((1, "jon", "msg", 14016L, 1236L, "2010-08-05T04:48:31Z"), (q1.Depth, q1.Author, q1.LinkKind, q1.MsgId!.Value, q1.TopicId!.Value, q1.Time!.Utc));
        var q2 = b.Quotes[1];
        Assert.Equal((2, "Ann", "profile", 9L, "2026-12-06T09:00:00Z"), (q2.Depth, q2.Author, q2.LinkKind, q2.MemberId!.Value, q2.Time!.Utc));
        Assert.Null(b.Quotes[2].Author);
        Assert.Equal(("Erny", (string?)null), (b.Quotes[3].Author, b.Quotes[3].LinkKind));
        Assert.Equal("Quoted text", b.Quotes[4].Header);
        Assert.Equal("reply text", b.TextNoQuotes);
        Assert.Contains("outer", b.Text);
        Assert.Empty(b.Links); // cite links aren't body links
    }

    [Fact]
    public void A_bbc_quote_without_a_cite_is_unexpected()
    {
        Assert.Throws<UnexpectedStructure>(() => P.Parse(3, "<blockquote class=\"bbc_standard_quote\">x</blockquote>", Date));
        Assert.Throws<UnexpectedStructure>(() => P.Parse(3, "<blockquote class=\"bbc_standard_quote\"><cite>Said someone</cite>x</blockquote>", Date));
    }

    [Theory]
    [InlineData(B + "?action=dlattach;topic=5.0;attach=77;image", "attachment", 77L)]
    [InlineData(B + "/topic,5.msg99.html#msg99", "msg", 99L)]
    [InlineData(B + "?msg=98", "msg", 98L)]
    [InlineData(B + "/topic,5.0.html", "topic", 5L)]
    [InlineData(B + "?action=profile;u=7", "profile", 7L)]
    [InlineData(B + "/board,3.0.html", "board", 3L)]
    [InlineData(B + "?action=help", "forum", null)]
    [InlineData("https://forum.test/talk/index.php/topic,6.0.html", "topic", 6L)]
    [InlineData("https://example.org/x", "external", null)]
    [InlineData("//example.org/x", "external", null)]
    [InlineData("hxxps://example.org/x", "other", null)]
    public void Links_are_classified(string href, string kind, long? id) => Assert.Equal((kind, id), P.Classify(href));

    [Fact]
    public void Mentions_embeds_proxied_images_and_inline_attachments()
    {
        var b = P.Parse(4, $"""
            <a href="{B}?action=profile;u=12" class="mention" data-mention="12">@Bob</a>
            <iframe src="https://www.youtube.com/embed/x"></iframe>
            <img src="{B[..B.LastIndexOf('/')]}/proxy.php?request=http%3A%2F%2Fold.example%2Fp.jpg&hash=abc">
            <img src="{B}?action=dlattach;topic=5.0;attach=55;image">
            """, Date);
        Assert.Equal([new Mention(1, 12, "Bob")], b.Mentions);
        Assert.Equal(["embed", "image"], b.Media.Select(m => m.Kind));
        Assert.Equal("http://old.example/p.jpg", b.Media[1].Url);
        Assert.Equal([55L], b.InlineAttachments);
        Assert.Contains("[embed]", b.Text);
    }
}

public class PostsParserTests
{
    private const string B = TestKit.Base;
    internal static readonly DateTimeOffset Date = new(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);
    internal static PostsParser Parser() => new(B, new TimeParser("UTC", "%d %B %Y, %H:%M:%S"));

    internal const string Guest = "<h4>Old Hive Guest</h4><ul class=\"user_info\"><li class=\"membergroup\">Guest</li></ul>";

    internal static string Footer(long id, string name, string after, bool image = false) =>
        $"<div class=\"attached\">{(image ? $"<div class=\"attachments_top\"><a href=\"{B}?action=dlattach;attach={id};image\"><img src=\"{B}?action=dlattach;topic=5.0;attach={id + 1};image\" id=\"thumb_{id}\"></a></div>" : "")}" +
        $"<div class=\"attachments_bot\"><a href=\"{B}?action=dlattach;attach={id}\"><img src=\"clip.png\" class=\"centericon\" alt=\"*\">&nbsp;{name}</a> \n<br>{after}</div></div>";

    [Fact]
    public void Posts_have_authors_times_edits_bodies_signatures_and_attachments()
    {
        var html = SmfPages.TopicPage(5, "Subject", [501, 502, 503],
            bodies: new Dictionary<long, string> { [501] = "First <b>post</b>", [502] = "Hi <HUGS>" },
            sigs: new Dictionary<long, string> { [501] = "my <i>sig</i>" },
            extras: new Dictionary<long, SmfPages.PostExtra>
            {
                [501] = new(Modified: "<span class=\"lastedit\">Last Edit</span>: 29 November 2026, 01:02:03 by Someone"),
                [502] = new(Poster: Guest, Time: "<strong>Today</strong> at 08:00:00",
                    Modified: "<span class=\"lastedit\">Last Edit</span>: Today at 09:00:00 by Mod&nbsp;<span id=\"reason\" class=\"lastedit\">Reason</span>: typo"),
                [503] = new(Footer: Footer(70, "a.pdf", "78.26 KB<br>downloaded 58 times") + Footer(80, "b.png", "27.74 KB, 489x345<br>viewed 1,204 times", image: true)),
            });
        var page = Parser().Parse(html, 5, Date);
        Assert.Equal(3, page.Posts.Count);
        Assert.Equal(3, page.BoardId);
        var (p1, p2, p3) = (page.Posts[0], page.Posts[1], page.Posts[2]);
        Assert.Equal(new Person(5, "Someone"), p1.Author);
        Assert.Equal(("Member", 1234L), (p1.Group, p1.PostCount!.Value));
        Assert.Equal("2026-11-28T22:34:44Z", p1.Posted.Utc);
        Assert.Equal(("2026-11-29T01:02:03Z", "Someone", (string?)null), (p1.Edit!.Time.Utc, p1.Edit.By, p1.Edit.Reason));
        Assert.Equal("First <b>post</b>", p1.BodyHtml); // the exact served slice
        Assert.Equal("First post", p1.Body.Text);
        Assert.Equal("my <i>sig</i>", p1.SignatureHtml);

        Assert.Equal(new Person(null, "Old Hive Guest"), p2.Author);
        Assert.Equal(("2026-12-06T08:00:00Z", true), (p2.Posted.Utc, p2.Posted.Relative));
        Assert.Equal(("2026-12-06T09:00:00Z", "Mod", "typo"), (p2.Edit!.Time.Utc, p2.Edit.By, p2.Edit.Reason));
        Assert.Equal("Hi <HUGS>", p2.Body.Text);
        Assert.Equal(1, p2.Counter);

        Assert.Equal(2, p3.Attachments.Count);
        var (a, b) = (p3.Attachments[0], p3.Attachments[1]);
        Assert.Equal((70L, "a.pdf", "78.26 KB", 80138L, false, "downloaded", 58L), (a.AttachId, a.Name, a.SizeText, a.SizeBytes!.Value, a.IsImage, a.CountKind, a.Count!.Value));
        Assert.Equal((80L, 489, 345, true, 81L, "viewed", 1204L), (b.AttachId, b.Width!.Value, b.Height!.Value, b.IsImage, b.ThumbId!.Value, b.CountKind, b.Count!.Value));
        Assert.Null(p3.Edit);
    }

    [Fact]
    public void Unexpected_pieces_fail_the_page()
    {
        PostsParser P() => Parser();
        string Page(SmfPages.PostExtra x) => SmfPages.TopicPage(5, "S", [501], extras: new Dictionary<long, SmfPages.PostExtra> { [501] = x });
        Assert.Throws<UnexpectedStructure>(() => P().Parse(Page(new(Time: "sometime")), 5, Date));
        Assert.Throws<UnexpectedStructure>(() => P().Parse(Page(new(Modified: "edited!")), 5, Date));
        Assert.Throws<UnexpectedStructure>(() => P().Parse(Page(new(Poster: "<h4>Name</h4><ul class=\"user_info\"><li class=\"membergroup\">Administrator</li></ul>")), 5, Date));
        Assert.Throws<UnexpectedStructure>(() => P().Parse(Page(new(Footer: Footer(70, "a.pdf", "lots of bytes"))), 5, Date));
    }

    [Fact]
    public void The_hash_ignores_counts_and_relative_quote_times_but_sees_edits()
    {
        string Page(string body, string? modified = null, string after = "downloaded 1 times") => SmfPages.TopicPage(5, "S", [501],
            bodies: new Dictionary<long, string> { [501] = body },
            extras: new Dictionary<long, SmfPages.PostExtra> { [501] = new(Modified: modified, Footer: Footer(70, "a.pdf", "1 KB<br>" + after)) });
        string H(string html, DateTimeOffset d) => Parser().Parse(html, 5, d).Posts[0].ContentHash;
        var quoteToday = $"<blockquote class=\"bbc_standard_quote\"><cite><a href=\"{B}?msg=9\">Quote from: A on Today at 09:00:00</a></cite>q</blockquote>x";
        var quoteDated = $"<blockquote class=\"bbc_standard_quote\"><cite><a href=\"{B}?msg=9\">Quote from: A on 06 December 2026, 09:00:00</a></cite>q</blockquote>x";
        var h = H(Page(quoteToday), Date);
        Assert.Equal(h, H(Page(quoteDated), Date.AddDays(3))); // "Today at" one day, a date the next: same post
        Assert.Equal(h, H(Page(quoteToday, after: "downloaded 99 times"), Date)); // download counts aren't content
        Assert.NotEqual(h, H(Page(quoteToday + "!"), Date));
        Assert.NotEqual(h, H(Page(quoteToday, "<span class=\"lastedit\">Last Edit</span>: Today at 09:30:00 by A"), Date));
    }
}

public class ExtractorTests : IDisposable
{
    private const string B = TestKit.Base;
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "paperwasp-extract-" + Guid.NewGuid().ToString("N"));
    private readonly Config.AppConfig _cfg;
    private readonly RawStore _raw;
    private readonly Archive _archive;
    private DateTimeOffset _t = new(2026, 12, 6, 10, 0, 0, TimeSpan.Zero);

    public ExtractorTests()
    {
        _cfg = TestKit.Config(c => c.Paths.DataDir = _dir);
        Directory.CreateDirectory(_dir);
        _raw = new RawStore(Path.Combine(_dir, "raw.sqlite"), new SecretRegistry());
        _archive = new Archive(Path.Combine(_dir, "archive.sqlite"));
    }

    public void Dispose()
    {
        _raw.Dispose();
        _archive.Dispose();
        try { Directory.Delete(_dir, true); } catch (IOException) { }
    }

    private long Put(Request req, string html, int status = 200, RClass cls = RClass.Valid, Dictionary<string, string>? headers = null)
    {
        _t = _t.AddMinutes(1);
        var h = new Dictionary<string, string>(headers ?? []) { ["content-type"] = "text/html; charset=UTF-8", ["date"] = _t.ToString("R") };
        return _raw.Put(new FetchResult
        {
            Request = req, Url = new ForumUrls(B).UrlFor(req), Method = "GET", Status = status, Headers = h, Body = Encoding.UTF8.GetBytes(html),
            Class = cls, Reason = "ok", MemberId = 7482, FetchedAt = _t, ServerDate = _t, Duration = 0.4,
        }, runId: 1);
    }

    private string Topic(string body2, string? modified2 = null) => SmfPages.TopicPage(3001, "Topic 3001", [3001001, 3001002],
        bodies: new Dictionary<long, string> { [3001002] = body2 },
        extras: new Dictionary<long, SmfPages.PostExtra> { [3001002] = new(Modified: modified2) });

    private Extractor X() => new(_cfg, _archive, _raw);
    private long L(string sql) => _archive.Connection.Long(sql);

    [Fact]
    public void Index_listing_and_topic_pages_become_tables_and_versions()
    {
        var w = new CrawlWorld();
        Put(Request.BoardIndex(), w.Index());
        Put(Request.Board(3, 0), w.Listing(3, 0));
        Put(Request.Topic(3001, 0), Topic("reply"));
        var st = X().CatchUp();
        Assert.Equal((3L, 0L), (st.Applied, st.Failed));
        Assert.Equal(1, L("SELECT count(*) FROM boards WHERE id = 25 AND parent_id = 3"));
        Assert.Equal(50, L("SELECT count(*) FROM topics WHERE board_id = 3"));
        Assert.Equal(2, L("SELECT count(*) FROM posts"));
        Assert.Equal(2, L("SELECT count(*) FROM post_versions WHERE change_kind = 'first'"));
        Assert.Equal(1, L("SELECT count(*) FROM members"));

        // the same page again: nothing new; then a silent change (render) and a marked edit
        Put(Request.Topic(3001, 0), Topic("reply"));
        Put(Request.Topic(3001, 0), Topic("reply, re-rendered"));
        Put(Request.Topic(3001, 0), Topic("reply, edited", "<span class=\"lastedit\">Last Edit</span>: 06 December 2026, 10:30:00 by Someone"));
        X().CatchUp();
        Assert.Equal(["first", "render", "edit"], Rows("SELECT change_kind FROM post_versions WHERE msg_id = 3001002 ORDER BY version"));
        Assert.Equal(3, L("SELECT version FROM posts WHERE msg_id = 3001002"));

        // reparse gives the same tables as the catch-ups did
        var before = Extractor.Digest(_archive.Connection);
        X().Reparse();
        Assert.Equal(before, Extractor.Digest(_archive.Connection));
    }

    [Fact]
    public void A_topic_that_moves_boards_takes_its_posts_along()
    {
        var w = new CrawlWorld();
        Put(Request.BoardIndex(), w.Index());
        Put(Request.Board(3, 0), w.Listing(3, 0));
        Put(Request.Topic(3001, 0), Topic("reply"));
        X().CatchUp();
        Assert.Equal(2, L("SELECT count(*) FROM posts WHERE topic_id = 3001 AND board_id = 3"));

        w.Boards[25].Insert(0, (3001, 120));
        Put(Request.Board(25, 0), w.Listing(25, 0));
        X().CatchUp();
        Assert.Equal(25, L("SELECT board_id FROM topics WHERE id = 3001"));
        Assert.Equal(2, L("SELECT count(*) FROM posts WHERE topic_id = 3001 AND board_id = 25"));
        Assert.Equal(1, L("SELECT count(*) FROM post_locations WHERE msg_id = 3001001 AND board_id = 3")); // where it was seen

        var before = Extractor.Digest(_archive.Connection);
        X().Reparse();
        Assert.Equal(before, Extractor.Digest(_archive.Connection));
    }

    [Fact]
    public void A_page_that_does_not_parse_is_rolled_back_and_counted()
    {
        Put(Request.Topic(3001, 0), Topic("ok"));
        var bad = SmfPages.TopicPage(3002, "T", [3002001], extras: new Dictionary<long, SmfPages.PostExtra> { [3002001] = new(Time: "never") });
        Put(Request.Topic(3002, 0), bad, cls: RClass.Unexpected);
        var st = X().CatchUp();
        Assert.Equal((1L, 1L), (st.Applied, st.Failed));
        Assert.Contains("post time 'never'", st.Failures[0]);
        Assert.Equal(0, L("SELECT count(*) FROM posts WHERE topic_id = 3002"));
        Assert.Equal(0, L("SELECT count(*) FROM topics WHERE id = 3002")); // the minimal topic row went with the rollback
    }

    [Fact]
    public void Guest_pages_and_other_members_pages_are_never_content()
    {
        Put(Request.Topic(3001, 0), FakeForum.Page(0, "abcdefghi", "0123456789abcdef0123456789abcdef", "<p>guest</p>"), cls: RClass.Guest);
        Put(Request.Topic(3001, 0), Topic("x"), cls: RClass.Blocked);
        var st = X().CatchUp();
        Assert.Equal(0, st.Applied);
        Assert.Equal(0, L("SELECT count(*) FROM posts"));
    }

    [Fact]
    public void Verify_and_dump_read_the_tables()
    {
        var w = new CrawlWorld();
        Put(Request.BoardIndex(), w.Index());
        Put(Request.Topic(3001, 0), Topic("=cmd|' /C calc'!A0"));
        X().CatchUp();
        var rep = Integrity.Run(_archive.Connection, _raw, 7482, hashes: true);
        Assert.Contains(rep.Lines, l => l.Contains("raw store SHA-256", StringComparison.Ordinal) && l.Contains("ok", StringComparison.Ordinal));
        var dir = Path.Combine(_dir, "csv");
        var files = CsvDump.Write(_archive.Connection, dir);
        Assert.Equal(2, files.Single(f => f.File == "posts.csv").Rows);
        var bytes = File.ReadAllBytes(Path.Combine(dir, "posts.csv"));
        Assert.Equal(new byte[] { 0xEF, 0xBB, 0xBF }, bytes[..3]); // BOM for Excel
        Assert.Contains("'=cmd", Encoding.UTF8.GetString(bytes)); // formula guard
        Assert.Equal("'-1", CsvDump.Cell("-1"));
        Assert.Equal("-1", CsvDump.Cell(-1L));
        Assert.Equal("\"a,\"\"b\"\"\"", CsvDump.Cell("a,\"b\""));
    }

    private List<string> Rows(string sql)
    {
        var l = new List<string>();
        using var cmd = _archive.Connection.Cmd(sql);
        using var r = cmd.ExecuteReader();
        while (r.Read()) l.Add(r.GetString(0));
        return l;
    }
}
