using CsCheck;
using Paperwasp.Net;
using Paperwasp.Parsers;
using static Paperwasp.Tests.SmfPages;

namespace Paperwasp.Tests;

public class LinkAndPagingTests
{
    [Fact]
    public void Links_accept_both_url_styles()
    {
        Assert.Equal((3L, 50L), Links.Board(B + "/board,3.50.html"));
        Assert.Equal((3L, 0L), Links.Board(B + "?board=3.0"));
        Assert.Null(Links.Board(B + "?action=unread;board=25")); // the "New" marker of a child board
        Assert.Equal(new TopicLink(369, null, 54230231, false), Links.Topic(B + "/topic,369.msg54230231.html#new"));
        Assert.Equal(new TopicLink(5, 100, null, false), Links.Topic(B + "?topic=5.100"));
        Assert.Equal(new TopicLink(5, null, null, true), Links.Topic(B + "/topic,5.new.html#new"));
        Assert.Null(Links.Topic(B + "/topic,5x.0.html"));
        Assert.Equal(7482L, Links.Profile(B + "?action=profile;u=7482"));
        Assert.Equal(12L, Links.Profile(B + "?action=profile;area=summary;u=12"));
        Assert.Null(Links.Profile(B + "?action=profile;area=showposts;u=12"));
    }

    [Fact]
    public void Person_is_a_profile_link_or_plain_text()
    {
        var doc = Html.Parse("<div id=a>by <a href=\"" + B + "?action=pm;u=5\">pm</a> <a href=\"" + B + "?action=profile;u=5\">Alice</a></div><div id=b> Old  Name </div><div id=c></div>");
        Assert.Equal(new Person(5, "Alice"), Links.PersonIn(doc.QuerySelector("#a")));
        Assert.Equal(new Person(null, "Old Name"), Links.PersonIn(doc.QuerySelector("#b")));
        Assert.Null(Links.PersonIn(doc.QuerySelector("#c")));
    }

    private static Pagination Read(string index) => Paging.Read(Html.Parse($"<div class=\"pagelinks\">{index}</div>"));

    [Fact]
    public void Pagination_reads_the_served_page()
    {
        var p = Read(PageIndex(B + "/board,3.{0}.html", 300, 2774, 50));
        Assert.Equal(new Pagination(7, 56, 50, 300, false), p);
        Assert.Equal(new Pagination(1, 1, null, 0, false), Read("")); // an empty board: no numbers at all
        Assert.Equal(new Pagination(1, 1, null, 0, false), Read(PageIndex(B + "/topic,3.{0}.html", 0, 12, 50)));
        // page 2 of 2: only "1" and the previous arrow, both offset 0 -> per page unknown
        Assert.Equal(new Pagination(2, 2, null, null, false), Read(PageIndex(B + "/topic,3.{0}.html", 50, 60, 50)));
        Assert.True(Read(PageIndex(B + "/topic,3.{0}.html", 0, 260, 50, allUrl: B + "/topic,3.0/all.html")).HasAllLink);
    }


    [Fact]
    public void Pagination_refuses_bad_indexes()
    {
        Assert.Throws<UnexpectedStructure>(() => Read($"<a class=\"nav_page\" href=\"{B}/board,3.50.html\">1</a><span class=\"current_page\">2</span>"));
        Assert.Throws<UnexpectedStructure>(() => Read($"<span class=\"current_page\">1</span><a class=\"nav_page\" href=\"{B}/board,3.50.html\">2</a><a class=\"nav_page\" href=\"{B}/board,3.120.html\">3</a>"));
        Assert.Throws<UnexpectedStructure>(() => Read($"<span class=\"current_page\">1</span><a class=\"nav_page\" href=\"{B}?action=x\">2</a>"));
        Assert.Throws<UnexpectedStructure>(() => Read($"<span class=\"current_page\">1</span><a class=\"nav_page\" href=\"{B}/board,3.50.html\">next</a>"));
        Assert.Throws<UnexpectedStructure>(() => Paging.Read(Html.Parse("<p>no index</p>")));
    }

    [Fact]
    public void Pagination_matches_constructPageIndex_everywhere() =>
        Gen.Select(Gen.Int[1, 6000], Gen.Int[0, 200], Gen.Int[0, 3].Select(i => new[] { 5, 10, 25, 50 }[i])).Sample(t =>
        {
            var (total, k, per) = t;
            var lastPage = (total + per - 1) / per;
            var page = k % lastPage + 1;
            var start = (long)(page - 1) * per;
            var p = Read(PageIndex(B + "/topic,9.{0}.html", start, total, per));
            Assert.Equal(page, p.CurrentPage);
            Assert.Equal(lastPage, p.LastPage);
            if (lastPage == 1 || (lastPage == 2 && page == 2))
                Assert.Null(p.PerPage);
            else
            {
                Assert.Equal(per, p.PerPage);
                Assert.Equal(start, p.CurrentStart);
            }
        });
}

public class TimeParserTests
{
    private static readonly TimeParser Utc = new("UTC", "%d %B %Y, %H:%M:%S");
    private static readonly DateTimeOffset Noon = new(2026, 12, 6, 12, 0, 0, TimeSpan.Zero);

    [Fact]
    public void Full_dates_parse()
    {
        Assert.Equal(new ParsedTime("16 August 2022, 04:10:20", "2022-08-16T04:10:20Z", false, false), Utc.Parse(" 16 August\u00a02022,  04:10:20 ", null));
        Assert.Equal("2022-08-16T04:10:20Z", Utc.Parse("16 aug 2022, 04:10:20", null)?.Utc);
        Assert.Null(Utc.Parse("31 February 2022, 04:10:20", null));
        Assert.Null(Utc.Parse("16 August 2022, 25:10:20", null));
        Assert.Null(Utc.Parse("Quote from: someone", null));
    }

    [Fact]
    public void Today_and_yesterday_use_the_server_date()
    {
        Assert.Equal(new ParsedTime("Today at 04:10:20", "2026-12-06T04:10:20Z", true, false), Utc.Parse("Today at 04:10:20", Noon));
        Assert.Equal("2026-12-05T23:59:59Z", Utc.Parse("Yesterday at 23:59:59", Noon)?.Utc);
        Assert.Null(Utc.Parse("Today at 04:10:20", null));
        Assert.True(Utc.Parse("Today at 00:01:00", new DateTimeOffset(2026, 12, 6, 0, 3, 0, TimeSpan.Zero))!.Ambiguous);
        Assert.True(Utc.Parse("Today at 23:50:00", new DateTimeOffset(2026, 12, 6, 23, 57, 0, TimeSpan.Zero))!.Ambiguous);
    }

    [Fact]
    public void Profile_zone_and_twelve_hour_formats()
    {
        var syd = new TimeParser("Australia/Sydney", "%B %d, %Y, %I:%M:%S %p");
        Assert.Equal("2026-11-28T11:34:44Z", syd.Parse("November 28, 2026, 10:34:44 PM", null)?.Utc); // AEDT, UTC+11
        Assert.Equal("2026-06-30T14:00:00Z", syd.Parse("July 01, 2026, 12:00:00 AM", null)?.Utc);    // AEST, UTC+10
        // Today in Sydney when it is 2026-12-06 20:00 UTC = 2026-12-07 07:00 AEDT
        Assert.Equal("2026-12-06T20:00:00Z", syd.Parse("Today at 07:00:00 AM", new DateTimeOffset(2026, 12, 6, 20, 0, 0, TimeSpan.Zero))?.Utc);
        Assert.Equal("%I:%M:%S %p", TimeParser.TimePart("%B %d, %Y, %I:%M:%S %p"));
        Assert.Equal("%H:%M:%S", TimeParser.TimePart("%d %B %Y, %H:%M:%S"));
    }

    [Fact]
    public void Trailing_time_splits_quote_headers()
    {
        var (prefix, t) = Utc.FindTrailing("Quote from: Old Name on 16 August 2022, 04:10:20", null)!.Value;
        Assert.Equal("Quote from: Old Name on", prefix);
        Assert.Equal("2022-08-16T04:10:20Z", t.Utc);
        Assert.Null(Utc.FindTrailing("Quote from: nobody", null));
    }
}

public class BoardParserTests
{
    [Fact]
    public void Board_index_categories_boards_children_and_redirects()
    {
        var idx = BoardIndexParser.Parse(SampleIndex());
        Assert.Equal([1L, 2L], idx.Categories.Select(c => c.CategoryId));
        Assert.Equal("General", idx.Categories[0].Name);
        var news = idx.AllBoards.Single(b => b.BoardId == 1);
        Assert.Equal((1234L, 56L), (news.Posts!.Value, news.Topics!.Value));
        Assert.Equal("The <b>news</b>", news.DescriptionHtml);
        Assert.Equal([new Person(5, "Someone")], news.Moderators);
        Assert.Equal("Today at 10:00:00", news.LastPostTime);
        var chem = idx.AllBoards.Single(b => b.BoardId == 3);
        Assert.Equal([new ChildLink(25, "Child", 10, 40, false)], chem.Children);
        var redirect = idx.AllBoards.Single(b => b.BoardId == 47);
        Assert.True(redirect.IsRedirect);
        Assert.Equal(129001L, redirect.RedirectClicks);
        Assert.Null(redirect.Posts);
    }

    [Fact]
    public void Board_index_child_markers_and_redirect_children()
    {
        var idx = BoardIndexParser.Parse(BoardIndex([(1, "C", [new Brd(2, "Parent", 100, 10) {
            Children = [new Child(11, "New one", 3, 30, New: true), new Child(14, "Away", 0, 77, Redirect: true)] }])]));
        Assert.Equal([new ChildLink(11, "New one", 3, 30, false), new ChildLink(14, "Away", null, 77, true)], idx.AllBoards.Single().Children);
    }

    [Fact]
    public void Board_index_refuses_surprises()
    {
        Assert.Throws<UnexpectedStructure>(() => BoardIndexParser.Parse(Frame("<div id=\"boardindex_table\"></div>")));
        Assert.Throws<UnexpectedStructure>(() => BoardIndexParser.Parse(Frame("<p>no table</p>")));
        Assert.Throws<UnexpectedStructure>(() => BoardIndexParser.Parse(BoardIndex([(1, "A", [new Brd(2, "x", 1, 1)]), (2, "B", [new Brd(2, "x", 1, 1)])])));
        Assert.Throws<UnexpectedStructure>(() => BoardIndexParser.Parse(SampleIndex().Replace("Topics: 56", "Threads: 56")));
        Assert.Throws<UnexpectedStructure>(() => BoardIndexParser.Parse(SampleIndex().Replace("id=\"b3\"", "id=\"b4\"")));
        Assert.Throws<UnexpectedStructure>(() => BoardIndexParser.Parse(SampleIndex().Replace("(Topics: 10, Posts: 40)", "(10 topics)")));
    }

    private static readonly Tpc[] Rows =
    [
        new(101, 1001, 1009, "Sticky one") { Sticky = true, Locked = true, Replies = 1234, Views = 56789 },
        new(102, 1002, 1002, "No replies") { Starter = "Guest Name", LastBy = "Guest Name" },
        new(103, 1003, 1010, "Moved & polled") { Moved = true, Poll = true, Replies = 3, NewFrom = 1005, Approved = false },
    ];

    [Fact]
    public void Board_page_topics()
    {
        var page = BoardPageParser.Parse(BoardPage(3, "Chemistry", Rows, start: 50, total: 160, children: [new Brd(25, "Child", 40, 10)]), 3);
        Assert.Equal("Chemistry", page.Name);
        Assert.Equal("A board about things.", page.DescriptionHtml);
        Assert.Equal(new Pagination(2, 4, 50, 50, false), page.Pagination);
        Assert.Equal([25L], page.ChildBoards.Select(c => c.BoardId));
        var (a, b, c) = (page.Topics[0], page.Topics[1], page.Topics[2]);
        Assert.Equal((101L, 1001L, 1009L, 1234L, 56789L), (a.TopicId, a.FirstMsgId, a.LastMsgId, a.Replies, a.Views));
        Assert.True(a.IsSticky && a.IsLocked && !a.IsMoved && a.IsApproved && !a.HasNew);
        Assert.Equal(new Person(5, "Someone"), a.Starter);
        Assert.Equal(new Person(6, "Other"), a.LastPoster);
        Assert.Equal("28 November 2026, 22:34:44", a.LastPostTimeText);
        Assert.Equal(1002L, b.LastMsgId); // topic,T.0#new with no replies: the first msg
        Assert.Equal(new Person(null, "Guest Name"), b.Starter);
        Assert.Equal(new Person(null, "Guest Name"), b.LastPoster);
        Assert.Equal("Moved & polled", c.Subject);
        Assert.True(c.IsMoved && c.HasPoll && c.HasNew && !c.IsApproved);
        Assert.Equal(2, c.Position);
    }

    [Fact]
    public void Board_page_refuses_surprises()
    {
        Assert.Throws<UnexpectedStructure>(() => BoardPageParser.Parse(BoardPage(3, "x", Rows, start: 50, total: 160), 4));
        Assert.Throws<UnexpectedStructure>(() => BoardPageParser.Parse(BoardPage(3, "x", [Rows[0], Rows[0]]), 3));
        Assert.Throws<UnexpectedStructure>(() => BoardPageParser.Parse(BoardPage(3, "x", Rows).Replace("Replies: 3", "Answers: 3"), 3));
        Assert.Throws<UnexpectedStructure>(() => BoardPageParser.Parse(BoardPage(3, "x", Rows).Replace("/topic,101.msg1009.html#new", "/topic,101.50.html"), 3));
        Assert.Throws<UnexpectedStructure>(() => BoardPageParser.Parse(BoardPage(3, "x", Rows).Replace("Started by", "Begun by"), 3));
        var empty = BoardPageParser.Parse(BoardPage(3, "Empty", []), 3);
        Assert.Empty(empty.Topics);
        Assert.Equal(new Pagination(1, 1, null, 0, false), empty.Pagination);
    }
}

public class TopicStructureTests
{
    [Fact]
    public void Topic_page_slots_and_served_start()
    {
        var page = TopicStructure.Parse(TopicPage(369, "Hello", [501, 502, 503], start: 100, totalPosts: 260, unapproved: new HashSet<long> { 503 }), 369);
        Assert.Equal((369L, 100L, "Hello"), (page.TopicId, page.Start, page.Subject));
        Assert.Equal([new PostSlot(501, 100, true), new PostSlot(502, 101, true), new PostSlot(503, 102, false)], page.Posts);
        Assert.Equal(new Pagination(3, 6, 50, 100, false), page.Pagination);
    }

    [Fact]
    public void First_page_post_has_no_number_and_page_two_of_two_infers_per_page()
    {
        Assert.Equal(0, TopicStructure.Parse(TopicPage(5, "s", [1, 2]), 5).Posts[0].Counter);
        var p2 = TopicStructure.Parse(TopicPage(5, "s", [51, 52], start: 50, totalPosts: 52), 5);
        Assert.Equal(new Pagination(2, 2, 50, 50, false), p2.Pagination);
    }

    [Fact]
    public void Broken_imported_markup_stays_inside_its_post()
    {
        var bodies = new Dictionary<long, string>
        {
            [801] = "<<<<<<very happy <HUGS> <rant mode off> <html><body>quoted page</body></html>",
            [802] = "<blockquote title=\"Quoted text\"><div>nested <div>divs</div></div></blockquote><a href=\"http://x\">broken",
            [803] = "<span class=\"page_number\">#99</span><div id=\"msg999\">fake post</div>",
        };
        var sigs = new Dictionary<long, string> { [801] = "<div><div>sig divs</div></div> </body>" };
        var page = TopicStructure.Parse(TopicPage(8017, "Hive", [801, 802, 803, 804], bodies: bodies, sigs: sigs), 8017);
        Assert.Equal([801L, 802, 803, 804], page.Posts.Select(p => p.MsgId));
        Assert.Equal([0L, 1, 2, 3], page.Posts.Select(p => p.Counter));
    }

    [Fact]
    public void Without_user_content_keeps_tags_and_body_span_finds_the_body()
    {
        var html = TopicPage(5, "s", [11], bodies: new Dictionary<long, string> { [11] = "<div>a</div>b" });
        var cut = TopicStructure.WithoutUserContent(html);
        Assert.DoesNotContain("<div>a</div>b", cut);
        Assert.Contains("<div class=\"inner\" data-msgid=\"11\" id=\"msg_11\"></div>", cut);
        var (_, body, close) = TopicStructure.BodySpan(html, 11);
        Assert.Equal("<div>a</div>b", html[body..close].Trim());
        Assert.Throws<UnexpectedStructure>(() => TopicStructure.WithoutUserContent("<div class=\"inner\" data-msgid=\"1\" id=\"msg_1\"><div>unclosed"));
    }

    [Fact]
    public void Topic_page_refuses_surprises()
    {
        var ok = TopicPage(5, "s", [1, 2, 3], start: 50, totalPosts: 200);
        Assert.Throws<UnexpectedStructure>(() => TopicStructure.Parse(ok, 6));
        Assert.Throws<UnexpectedStructure>(() => TopicStructure.Parse(ok.Replace("#51", "#57"), 5));
        Assert.Throws<UnexpectedStructure>(() => TopicStructure.Parse(TopicPage(5, "s", [1, 2, 3], start: 50, totalPosts: 200, formStart: 100), 5));
        Assert.Throws<UnexpectedStructure>(() => TopicStructure.Parse(TopicPage(5, "s", [1, 1]), 5));
        Assert.Throws<UnexpectedStructure>(() => TopicStructure.Parse(TopicPage(5, "s", []), 5));
        Assert.Throws<UnexpectedStructure>(() => TopicStructure.Parse(ok.Replace("quickmod2", "quickmod"), 5));
        Assert.Throws<UnexpectedStructure>(() => TopicStructure.Parse(ok.Replace(B + "/topic,5.0.html\">1", B + "/topic,6.0.html\">1"), 5));
    }
}

public class MemberAndFeedParserTests
{
    private static readonly (long, string, string, string, long)[] Rows =
        [(5, "Alice", "Member", "2020-01-02", 1234), (7, "Bob", "", "", 0), (9, "Carl & Co", "Global Moderator", "2012-05-23", 5)];

    [Fact]
    public void Member_list_rows()
    {
        var page = MembersParser.ParseList(MemberList(Rows, start: 50), 50);
        Assert.Equal(new Pagination(2, 3, 50, 50, false), page.Pagination);
        Assert.Equal(new MemberRow(5, "Alice", "Member", "2020-01-02", 1234, "https://example.org/", false), page.Rows[0]);
        Assert.Equal(new MemberRow(7, "Bob", "", "", 0, "https://example.org/", true), page.Rows[1]);
        Assert.Equal("Carl & Co", page.Rows[2].Name);
    }

    [Fact]
    public void Member_list_refuses_surprises()
    {
        Assert.Throws<UnexpectedStructure>(() => MembersParser.ParseList(MemberList(Rows, sort: "post_count"), 0));
        Assert.Throws<UnexpectedStructure>(() => MembersParser.ParseList(MemberList(Rows, start: 50), 0));
        Assert.Throws<UnexpectedStructure>(() => MembersParser.ParseList(MemberList([]), 0));
        Assert.Throws<UnexpectedStructure>(() => MembersParser.ParseList(MemberList(Rows).Replace("2020-01-02", "2 Jan 2020"), 0));
    }

    [Fact]
    public void Profile_fields()
    {
        var p = MembersParser.ParseProfile(Profile(42, avatar: SmfPages.Root + "/custom_avatar/avatar_42_1.png", extra: "<dt>Favourite reagent:</dt><dd>NaBH4</dd>"), 42);
        Assert.Equal(("carl", "Global Moderator"), (p.Name, p.Position));
        Assert.Equal(SmfPages.Root + "/custom_avatar/avatar_42_1.png", p.AvatarUrl);
        Assert.Equal(("https://example.org/", "My site"), (p.WebsiteUrl, p.WebsiteTitle));
        Assert.False(p.Online);
        Assert.Equal(5626, p.PostCount);
        Assert.Equal("23 May 2012, 07:56:42", p.Fields["registered"]);
        Assert.Equal("12 November 2026, 20:34:45", p.Fields["last_active"]);
        Assert.Equal("Male", p.Custom["gender"]);
        Assert.Equal("NaBH4", p.Custom["Favourite reagent"]);
        Assert.Equal("Yours, <b>carl</b>", p.SignatureHtml);
        Assert.Null(MembersParser.ParseProfile(Profile(42, signature: null, lastActive: null), 42).SignatureHtml);
    }

    [Fact]
    public void Profile_refuses_surprises()
    {
        Assert.Throws<UnexpectedStructure>(() => MembersParser.ParseProfile(Profile(42), 43));
        Assert.Throws<UnexpectedStructure>(() => MembersParser.ParseProfile(Profile(42, menuId: 41), 42));
        Assert.Throws<UnexpectedStructure>(() => MembersParser.ParseProfile(Profile(42).Replace("Date registered", "Joined"), 42));
        Assert.Throws<UnexpectedStructure>(() => MembersParser.ParseProfile(Profile(42, name: ""), 42));
    }

    [Fact]
    public void Feed_posts()
    {
        var f = FeedParser.Parse(Feed([(900, 369, 3, 5, "2026-12-05 10:00:00"), (899, 12, 100, 0, "2026-12-04 09:00:00")]));
        Assert.Equal([new FeedPost(900, 369, 3, 5, "2026-12-05T10:00:00Z"), new FeedPost(899, 12, 100, null, "2026-12-04T09:00:00Z")], f);
        Assert.Throws<UnexpectedStructure>(() => FeedParser.Parse("<?xml version=\"1.0\"?><rss><channel/></rss>"));
        Assert.Throws<UnexpectedStructure>(() => FeedParser.Parse("<smf:xml-feed xmlns:smf=\"x\"><recent-post><id>1</id>"));
        Assert.Throws<UnexpectedStructure>(() => FeedParser.Parse(Feed([(900, 369, 3, 5, "x")]).Replace("<id>369</id>", "<id>abc</id>")));
        Assert.Throws<UnexpectedStructure>(() => FeedParser.Parse("<!DOCTYPE x [<!ENTITY e SYSTEM \"file:///c:/windows/win.ini\">]><smf:xml-feed xmlns:smf=\"x\">&e;</smf:xml-feed>"));
    }
}

public class ValidateTests
{
    [Fact]
    public void Checks_per_kind_and_per_page_against_config()
    {
        var v = new Validate(TestKit.Config());
        Assert.Null(v.Problem(Request.BoardIndex(), SampleIndex()));
        Assert.Null(v.Problem(Request.Topic(5, 50), TopicPage(5, "s", [1, 2], start: 50, totalPosts: 200)));
        Assert.Null(v.Problem(Request.TopicMsg(5, 2), TopicPage(5, "s", [1, 2], start: 50, totalPosts: 200)));
        Assert.Contains("25 posts per page", v.Problem(Request.Topic(5, 25), TopicPage(5, "s", [1, 2], start: 25, totalPosts: 200, perPage: 25)));
        Assert.Contains("topics per page", v.Problem(Request.Board(3, 20), BoardPage(3, "b", [new Tpc(1, 2, 2, "x")], start: 20, total: 100, perPage: 20)));
        Assert.Contains("not 6", v.Problem(Request.Topic(6), TopicPage(5, "s", [1])));
        Assert.Null(v.Problem(Request.MemberList(50), MemberList([(5, "A", "", "", 0)], start: 50)));
        Assert.Null(v.Problem(Request.Profile(42), Profile(42)));
        Assert.Null(v.Problem(Request.Feed(), Feed([(1, 2, 3, 4, "2026-12-05 10:00:00")])));
        Assert.Null(v.For(Request.Avatar(TestKit.Base[..TestKit.Base.LastIndexOf('/')] + "/avatars/a.png")));
        Assert.NotNull(v.For(Request.Board(3)));
    }

    [Fact]
    public void A_failed_check_makes_the_page_class_7_and_it_is_still_kept()
    {
        using var rig = TestKit.MakeRig();
        rig.Login.Ensure();
        var v = new Validate(rig.Config);
        var good = rig.Fetcher.Fetch(Request.Topic(369), check: v.For(Request.Topic(369)));
        Assert.Equal(RClass.Valid, good.Class);
        rig.Forum.Routes[TestKit.Base + "/topic,370.0.html"] = _ => FakeForum.MemberPage("<div id=\"forumposts\"></div>");
        var bad = rig.Fetcher.Fetch(Request.Topic(370), check: v.For(Request.Topic(370)));
        Assert.Equal(RClass.Unexpected, bad.Class);
        Assert.Contains("#top_subject", bad.Reason);
        Assert.Equal(RClass.Unexpected, rig.Hook.Records[^1].Class); // kept by the response hook like any other
    }
}
