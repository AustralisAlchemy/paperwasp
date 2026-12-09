using System.Text;
using CsCheck;
using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

public class UrlsTests
{
    private static readonly ForumUrls U = new(TestKit.Base);

    [Theory]
    [InlineData("https://www.forum.test/talk/index.php")]
    [InlineData("https://www.forum.test/talk/index.php/board,3.50.html")]
    [InlineData("https://www.forum.test/talk/index.php/topic,369.0.html")]
    [InlineData("https://www.forum.test/talk/index.php/topic,369.msg54230231.html")]
    [InlineData("https://www.forum.test/talk/index.php?action=profile;u=7482")]
    [InlineData("https://www.forum.test/talk/index.php?action=mlist;sort=real_name;start=100")]
    [InlineData("https://www.forum.test/talk/index.php?action=.xml;type=smf;sa=recent;limit=255")]
    [InlineData("https://www.forum.test/talk/index.php?action=.xml;type=smf;sa=recent;limit=255;board=4")]
    [InlineData("https://www.forum.test/talk/index.php?action=login")]
    [InlineData("https://www.forum.test/talk/index.php?action=login2")]
    [InlineData("https://www.forum.test/talk/index.php?action=login2;sa=check;member=7482")]
    [InlineData("https://www.forum.test/robots.txt")]
    [InlineData("https://www.forum.test/talk/custom_avatar/avatar_7482_1669.png")]
    [InlineData("https://www.forum.test/talk/avatars/Actors/Bruce.jpg")]
    public void Canonical_urls_round_trip(string url)
    {
        var r = U.ParseCanonical(url);
        Assert.NotNull(r);
        Assert.Equal(url, U.UrlFor(r!));
    }

    [Theory]
    [InlineData("https://www.forum.test/talk/index.php/board,03.0.html")]
    [InlineData("https://www.forum.test/talk/index.php/board,3.0.html#top")]
    [InlineData("https://www.forum.test/talk/index.php?board=3.0")]
    [InlineData("http://www.forum.test/talk/index.php/board,3.0.html")]
    [InlineData("https://forum.test/talk/index.php/board,3.0.html")]
    [InlineData("https://www.forum.test/talk/index.php/topic,5.new.html")]
    [InlineData("https://www.forum.test/talk/index.php/topic,5.0/all.html")]
    [InlineData("https://www.forum.test/talk/index.php?action=profile;u=5;area=summary")]
    [InlineData("https://www.forum.test/talk/index.php?action=mlist;sort=posts;start=0")]
    [InlineData("https://www.forum.test/talk/index.php/board,0.0.html")]
    [InlineData("https://www.forum.test/talk/custom_avatar/../index.php")]
    [InlineData("https://www.forum.test/talk/custom_avatar/a.php")]
    [InlineData("https://www.forum.test/talk/custom_avatar/a.png?x=1")]
    [InlineData("https://www.forum.test/talk/avatars/a%2e.png")]
    [InlineData("https://other.test/talk/avatars/a.png")]
    public void Non_canonical_urls_are_not_requests(string url) => Assert.Null(U.ParseCanonical(url));

    public static Gen<Request> GenRequest =>
        Gen.OneOf(
            Gen.Const(Request.BoardIndex()), Gen.Const(Request.LoginPage()), Gen.Const(Request.LoginPost()), Gen.Const(Request.Robots()),
            Gen.Long[1, 9_999_999_999].Select(Gen.Long[0, 200_000], (i, s) => Request.Board(i, s)),
            Gen.Long[1, 9_999_999_999].Select(Gen.Long[0, 200_000], (i, s) => Request.Topic(i, s)),
            Gen.Long[1, 9_999_999_999].Select(Gen.Long[1, 9_999_999_999], (i, m) => Request.TopicMsg(i, m)),
            Gen.Long[1, 9_999_999_999].Select(Request.Profile),
            Gen.Long[1, 9_999_999_999].Select(Request.LoginCheck),
            Gen.Long[0, 1_000_000].Select(s => Request.MemberList(s)),
            Gen.Long[0, 999].Select(b => Request.Feed(b == 0 ? null : b)),
            Gen.String[Gen.Char["abcXYZ019_-"], 1, 12].Select(n => Request.Avatar($"https://www.forum.test/talk/custom_avatar/{n}.png")));

    [Fact]
    public void Property_parse_of_url_for_is_identity() =>
        GenRequest.Sample(r => U.ParseCanonical(U.UrlFor(r)) == r, iter: 5000);

    [Theory]
    [InlineData("/talk/index.php/topic,9.0.html", "https://www.forum.test/talk/index.php/topic,9.0.html")]
    [InlineData("http://forum.test/talk/index.php", "https://www.forum.test/talk/index.php")]
    [InlineData("https://FORUM.test/talk/index.php?action=login", "https://www.forum.test/talk/index.php?action=login")]
    [InlineData("https://www.forum.test:8080/talk/index.php", "https://www.forum.test:8080/talk/index.php")]
    [InlineData("https://evil.test/talk/index.php", "https://evil.test/talk/index.php")]
    [InlineData("index.php?action=login", "")]
    [InlineData("//evil.test/x", "")]
    public void Normalise_redirect(string location, string expected) => Assert.Equal(expected, U.NormaliseRedirect(location));
}

public class AllowlistTests
{
    private static AllowlistPolicy Policy(Action<AllowlistPolicy>? t = null)
    {
        var p = new AllowlistPolicy(TestKit.Config());
        t?.Invoke(p);
        return p;
    }

    private static readonly string B = TestKit.Base;

    [Fact]
    public void Canonical_requests_pass()
    {
        var p = Policy();
        Assert.Equal(Request.Board(3, 50), Allowlist.Check(p, B + "/board,3.50.html", "GET"));
        Assert.Equal(Request.LoginPost(), Allowlist.Check(p, B + "?action=login2", "POST"));
    }

    [Theory]
    [InlineData("/board,3.25.html", "aligned")]
    [InlineData("/topic,3.10.html", "aligned")]
    [InlineData("?action=mlist;sort=real_name;start=7", "aligned")]
    [InlineData("/board,47.0.html", "redirect board")]
    [InlineData("/topic,3.msg99.html", "sync mode")]
    [InlineData("?action=login2;sa=check;member=1", "another member")]
    [InlineData("?action=logout", "forbidden action")]
    [InlineData("?action=dlattach;topic=1.0;attach=5", "forbidden action")]
    [InlineData("?action=markasread;sa=all", "forbidden action")]
    [InlineData("?action=unread;all", "forbidden action")]
    [InlineData("?action=search2", "forbidden action")]
    [InlineData("/topic,3.0/all.html", "forbidden pattern")]
    [InlineData("/topic,3.new.html", "forbidden pattern")]
    [InlineData("/board,3.0/sort,first_post.html", "not a canonical")]
    [InlineData("?PHPSESSID=abc", "forbidden pattern")]
    [InlineData("/board,3.0.html#x", "malformed")]
    [InlineData("/board,3.0.html x", "malformed")]
    public void Refusals(string tail, string reasonPart)
    {
        var e = Assert.Throws<Refused>(() => Allowlist.Check(Policy(), B + tail, "GET"));
        Assert.Contains(reasonPart, e.Reason);
    }

    [Fact]
    public void Method_must_match_kind()
    {
        Assert.Throws<Refused>(() => Allowlist.Check(Policy(), B + "?action=login2", "GET"));
        Assert.Throws<Refused>(() => Allowlist.Check(Policy(), B, "POST"));
    }

    [Fact]
    public void Robots_and_feed_switches()
    {
        Assert.Throws<Refused>(() => Allowlist.Check(Policy(), "https://www.forum.test/robots.txt", "GET"));
        Assert.Throws<Refused>(() => Allowlist.Check(Policy(p => p.FeedEnabled = false), B + "?action=.xml;type=smf;sa=recent;limit=255", "GET"));
        Assert.Equal(Request.TopicMsg(3, 99), Allowlist.Check(Policy(p => p.AllowTopicMsg = true), B + "/topic,3.msg99.html", "GET"));
    }

    [Fact]
    public void Property_no_url_carrying_the_session_ever_passes()
    {
        var gen = UrlsTests.GenRequest.Select(Gen.String[Gen.Char["abcdefghijklmnopqrstuvwxyz0123456789"], 6, 12], Gen.String[Gen.Char["0123456789abcdef"], 32, 32],
            Gen.Int[0, 3], (r, sv, sid, mode) => (r, sv, sid, mode));
        gen.Sample(t =>
        {
            var p = Policy(x => x.AllowTopicMsg = true);
            p.RegisterSessionValue(t.sv);
            p.RegisterSessionValue(t.sid);
            var url = p.Urls.UrlFor(t.r);
            var bad = t.mode switch
            {
                0 => url + ";" + t.sv + "=" + t.sid,
                1 => url + (url.Contains('?') ? ";" : "?") + "sesc=" + t.sid,
                2 => url.Insert(url.Length - 1, t.sid),
                _ => url + "?" + t.sv,
            };
            try { Allowlist.Check(p, bad, t.r.Method); return false; }
            catch (Refused) { return true; }
        }, iter: 3000);
    }

    [Fact]
    public void Property_forbidden_actions_never_pass() =>
        Gen.Int[0, Allowlist.ForbiddenActions.Count - 1].Select(Gen.Int[0, 2], (i, m) => (a: Allowlist.ForbiddenActions.ElementAt(i), m)).Sample(t =>
        {
            var url = t.m switch { 0 => $"{B}?action={t.a}", 1 => $"{B}?action={t.a};topic=1.0", _ => $"{B}?board=1.0;action={t.a}" };
            try { Allowlist.Check(Policy(), url, "GET"); return false; }
            catch (Refused) { return true; }
        });

    [Fact]
    public void Property_unaligned_starts_are_refused() =>
        Gen.Long[1, 9999].Select(Gen.Long[1, 500_000], (id, s) => (id, s)).Where(t => t.s % 50 != 0).Sample(t =>
        {
            foreach (var url in new[] { $"{B}/board,{t.id}.{t.s}.html", $"{B}/topic,{t.id}.{t.s}.html", $"{B}?action=mlist;sort=real_name;start={t.s}" })
            {
                try { Allowlist.Check(Policy(), url, "GET"); return false; }
                catch (Refused) { }
            }
            return true;
        });

    [Fact]
    public void Redirect_targets()
    {
        var p = Policy(x => x.AllowTopicMsg = true);
        Assert.Equal(Request.LoginCheck(7482), Allowlist.RedirectTarget(p, Request.LoginPost(), B + "?action=login2;sa=check;member=7482"));
        Assert.Equal(Request.BoardIndex(), Allowlist.RedirectTarget(p, Request.LoginCheck(7482), B));
        Assert.Equal(Request.Topic(9), Allowlist.RedirectTarget(p, Request.Topic(5), "/talk/index.php/topic,9.0.html"));
        Assert.Equal(Request.Topic(9), Allowlist.RedirectTarget(p, Request.TopicMsg(5, 77), B + "/topic,9.0.html"));
        Assert.Equal(Request.Board(3), Allowlist.RedirectTarget(p, Request.Board(3), "http://forum.test/talk/index.php/board,3.0.html"));
        Assert.Null(Allowlist.RedirectTarget(p, Request.Topic(5), B + "/topic,9.50.html"));
        Assert.Null(Allowlist.RedirectTarget(p, Request.Board(3), B + "/board,4.0.html"));
        Assert.Null(Allowlist.RedirectTarget(p, Request.LoginPost(), B + "?action=reminder"));
        Assert.Null(Allowlist.RedirectTarget(p, Request.LoginPost(), B + "?action=logout;abcdef=0123456789abcdef0123456789abcdef"));
        Assert.Null(Allowlist.RedirectTarget(p, Request.Board(3), "https://elsewhere.test/"));
        Assert.Null(Allowlist.RedirectTarget(p, Request.Board(3), null));
    }
}

public class ClassifierTests
{
    private static Classification C(Request r, int status, string body, string ctype = "text/html; charset=UTF-8", StructureCheck? check = null) =>
        Classifier.Classify(r, status, new Dictionary<string, string> { ["content-type"] = ctype }, body, 7482, check);

    private static string Page(long member, string content = "<p>x</p>") => FakeForum.Page(member, "abcdefghi", new string('a', 32), content);

    [Fact]
    public void Banned_text_in_javascript_is_not_a_ban() =>
        Assert.Equal(RClass.Valid, C(Request.LoginPage(), 200, Page(0)).Class);

    [Fact]
    public void Ban_inside_fatal_error_box_is_blocked() =>
        Assert.Equal(RClass.Blocked, C(Request.Board(1), 403, Page(7482, FakeForum.FatalError("Sorry Tester, you are banned from using this forum!"))).Class);

    [Fact]
    public void Warning_in_notice_box_is_blocked() =>
        Assert.Equal(RClass.Blocked, C(Request.Board(1), 200, Page(7482, "<div class=\"noticebox\">You have been warned by a moderator</div>")).Class);

    [Theory]
    [InlineData(503, RClass.Maintenance)]
    [InlineData(500, RClass.Transient)]
    [InlineData(502, RClass.Transient)]
    [InlineData(429, RClass.Blocked)]
    [InlineData(406, RClass.Blocked)]
    [InlineData(0, RClass.Transient)]
    public void Status_classes(int status, RClass expected) => Assert.Equal(expected, C(Request.Board(1), status, Page(7482)).Class);

    [Fact]
    public void Firewall_403_without_smf_markers_is_blocked() =>
        Assert.Equal(RClass.Blocked, C(Request.Board(1), 403, "<html><body>Forbidden</body></html>").Class);

    [Fact]
    public void Challenge_page_is_blocked() =>
        Assert.Equal(RClass.Blocked, C(Request.Board(1), 200, "<html><title>Just a moment...</title><div class=\"cf-chl\"></div></html>").Class);

    [Fact]
    public void Guest_page_and_other_member()
    {
        Assert.Equal(RClass.Guest, C(Request.Board(1), 200, Page(0)).Class);
        Assert.Equal(RClass.Blocked, C(Request.Board(1), 200, Page(1234)).Class);
    }

    [Fact]
    public void Smf_not_found_and_off_limits()
    {
        Assert.Equal(RClass.NotFound, C(Request.Topic(1), 404, Page(7482, FakeForum.FatalError("The topic or board you are looking for appears to be either missing or off limits to you."))).Class);
        Assert.Equal(RClass.NotFound, C(Request.Topic(1), 403, Page(7482, FakeForum.FatalError("off limits"))).Class);
    }

    [Fact]
    public void Fatal_error_with_200_and_structure_problems_are_unexpected()
    {
        Assert.Equal(RClass.Unexpected, C(Request.Board(1), 200, Page(7482, FakeForum.FatalError("odd"))).Class);
        var r = C(Request.Board(1), 200, Page(7482), check: (_, _) => "no topic list");
        Assert.Equal(RClass.Unexpected, r.Class);
        Assert.Equal("no topic list", r.Reason);
    }

    [Fact]
    public void Shell_500_page_is_transient() =>
        Assert.Equal(RClass.Transient, C(Request.Topic(14152), 500, "<!-- SHTML Wrapper - 500 Server Error -->").Class);

    [Fact]
    public void Avatars_feed_robots()
    {
        Assert.Equal(RClass.Valid, C(Request.Avatar("https://www.forum.test/talk/avatars/a.png"), 200, "", "image/png").Class);
        Assert.Equal(RClass.Unexpected, C(Request.Avatar("https://www.forum.test/talk/avatars/a.png"), 200, Page(7482)).Class);
        Assert.Equal(RClass.NotFound, C(Request.Avatar("https://www.forum.test/talk/avatars/a.png"), 404, "").Class);
        Assert.Equal(RClass.Valid, C(Request.Feed(), 200, "<?xml version=\"1.0\"?><smf:xml-feed/>", "text/xml").Class);
        Assert.Equal(RClass.Blocked, C(Request.Feed(), 403, "nope", "text/plain").Class);
        Assert.Equal(RClass.NotFound, C(Request.Robots(), 404, "", "text/plain").Class);
    }

    [Fact]
    public void Identity_and_session_are_read()
    {
        var r = C(Request.Board(1), 200, Page(7482));
        Assert.Equal(7482, r.MemberId);
        Assert.Equal("abcdefghi", r.SessionVar);
        Assert.Equal(new string('a', 32), r.SessionId);
    }
}

public class PacerTests
{
    private static PacingConfig Cfg(double min = 3, double max = 5) => new() { MinDelay = min, MaxDelay = max };

    [Fact]
    public void Refuses_min_delay_below_floor() =>
        Assert.Throws<ArgumentException>(() => new Pacer(Cfg(1.0, 5), new FakeClock(), new Random(1)));

    [Fact]
    public void Second_request_in_flight_throws()
    {
        var p = new Pacer(Cfg(), new FakeClock(), new Random(1));
        p.BeforeRequest(default);
        Assert.Throws<InvalidOperationException>(() => p.BeforeRequest(default));
    }

    [Fact]
    public void Gap_is_measured_from_the_end_of_the_previous_response_and_stays_in_range()
    {
        var clock = new FakeClock();
        var p = new Pacer(Cfg(), clock, new Random(7));
        p.BeforeRequest(default);
        clock.Advance(TimeSpan.FromSeconds(10)); // a slow response doesn't count as gap
        p.AfterResponse(10);
        for (var i = 0; i < 200; i++)
        {
            var before = clock.Monotonic;
            var gap = p.NextGap;
            Assert.InRange(gap, 3.0, 5.0);
            clock.Advance(TimeSpan.FromSeconds(1)); // time spent parsing counts toward the gap
            p.BeforeRequest(default);
            Assert.Equal(gap, clock.Monotonic - before, 1e-6);
            p.AfterResponse(0.4);
        }
    }

    [Fact]
    public void Floor_holds_even_with_extreme_random()
    {
        var p = new Pacer(Cfg(2.0, 2.0), new FakeClock(), new Random(1));
        p.BeforeRequest(default);
        p.AfterResponse(0.1);
        Assert.True(p.NextGap >= 2.0);
        p.RaiseFloor(10);
        p.BeforeRequest(default);
        p.AfterResponse(0.1);
        Assert.True(p.NextGap >= 10);
    }

    [Fact]
    public void Slows_down_when_the_server_slows_and_relaxes_after()
    {
        var logs = new List<string>();
        var p = new Pacer(Cfg(), new FakeClock(), new Random(1), logs.Add);
        void One(double d) { p.BeforeRequest(default); p.AfterResponse(d); }
        for (var i = 0; i < 20; i++) One(0.4);
        Assert.Equal(1.0, p.Multiplier);
        for (var i = 0; i < 2; i++) One(2.0);
        Assert.Equal(1.5, p.Multiplier);
        for (var i = 0; i < 15; i++) One(2.0);
        Assert.Equal(4.0, p.Multiplier); // x1.5 per window of 5 slow responses, capped at x4
        for (var i = 0; i < 100; i++) One(0.4);
        Assert.Equal(1.0, p.Multiplier);
        Assert.Contains(logs, l => l.Contains("server slower"));
        Assert.Contains(logs, l => l.Contains("back to normal"));
    }

    [Fact]
    public void A_single_spike_raises_one_step_not_four()
    {
        var p = new Pacer(Cfg(), new FakeClock(), new Random(1));
        void One(double d) { p.BeforeRequest(default); p.AfterResponse(d); }
        for (var i = 0; i < 20; i++) One(0.37);
        One(4.54); // run 4, 07:00: one slow page among normal ones
        for (var i = 0; i < 10; i++) One(0.37);
        Assert.Equal(1.5, p.Multiplier);
        for (var i = 0; i < 20; i++) One(0.37);
        Assert.Equal(1.0, p.Multiplier);
    }

    [Fact]
    public void Reconnect_cost_is_not_counted_as_a_slow_server()
    {
        var p = new Pacer(Cfg(), new FakeClock(), new Random(1));
        void One(double d, double? setup = null) { p.BeforeRequest(default); p.AfterResponse(d, setup); }
        for (var i = 0; i < 20; i++) One(0.37);
        for (var i = 0; i < 20; i++) One(0.83, 0.46); // every request on a new connection
        Assert.Equal(1.0, p.Multiplier);
        Assert.Equal(20, p.NewConnections);
        for (var i = 0; i < 20; i++) One(0.83 + 1.0, 0.46); // the server itself slower: still caught
        Assert.True(p.Multiplier > 1.0);
    }

    [Fact]
    public void Run_4_replay_does_not_get_stuck_at_x4()
    {
        // The server as measured in run 4: 0.37 s, plus 0.46 s for a new connection when the previous one sat
        // idle 15 s or more (it drops idle connections), and one 4.54 s spike at request 200.
        var clock = new FakeClock();
        var p = new Pacer(Cfg(), clock, new Random(4));
        var maxAfter = 1.0;
        double? last = null;
        for (var i = 0; i < 350; i++)
        {
            p.BeforeRequest(default);
            var idle = last is { } l ? clock.Monotonic - l : 0;
            double? setup = idle >= 15 ? 0.46 : null;
            var d = (i == 200 ? 4.54 : 0.37) + (setup ?? 0);
            clock.Advance(TimeSpan.FromSeconds(d));
            p.AfterResponse(d, setup);
            last = clock.Monotonic;
            if (i > 200) maxAfter = Math.Max(maxAfter, p.Multiplier);
        }
        Assert.Equal(1.5, maxAfter);   // the old rule went to x4 and stayed there 41 minutes
        Assert.Equal(1.0, p.Multiplier);
        Assert.Equal(0, p.NewConnections); // gaps of 3-7.5 s never outlast the keep-alive
    }

    [Fact]
    public void Backoff_doubles_with_jitter_caps_and_exhausts()
    {
        var b = new Backoff(new BackoffConfig(), new Random(3));
        var waits = Enumerable.Range(0, 10).Select(_ => b.Failure()).ToList();
        Assert.InRange(waits[0], 60, 69);
        Assert.InRange(waits[1], 102, 138);
        Assert.All(waits, w => Assert.InRange(w, 60, 3600));
        Assert.InRange(waits[^1], 3600 * 0.85, 3600); // at the cap, jitter still applies
        Assert.True(b.Exhausted);
        b.Success();
        Assert.False(b.Exhausted);
    }

    [Fact]
    public void Retry_after_parses_seconds_and_dates()
    {
        var now = new DateTimeOffset(2026, 12, 6, 0, 0, 0, TimeSpan.Zero);
        Assert.Equal(3600, Backoff.ParseRetryAfter("3600", now));
        Assert.Equal(120, Backoff.ParseRetryAfter("Sun, 06 Dec 2026 00:02:00 GMT", now));
        Assert.Null(Backoff.ParseRetryAfter("soon", now));
    }

    [Fact]
    public void Quiet_hours_in_their_own_zone()
    {
        var q = new QuietHours(new QuietHoursConfig { Start = "22:00", End = "06:00", Timezone = "Australia/Sydney" });
        // 2026-12-06 12:00 UTC = 23:00 Sydney (AEDT, UTC+11)
        Assert.True(q.IsQuiet(new DateTimeOffset(2026, 12, 6, 12, 0, 0, TimeSpan.Zero)));
        Assert.False(q.IsQuiet(new DateTimeOffset(2026, 12, 6, 2, 0, 0, TimeSpan.Zero)));
        Assert.False(new QuietHours(new QuietHoursConfig()).IsQuiet(DateTimeOffset.UtcNow));
    }

    [Fact]
    public void Iana_zone_lookup_works() =>
        Assert.Equal(TimeSpan.FromHours(11), TimeZoneInfo.FindSystemTimeZoneById("Australia/Sydney").GetUtcOffset(new DateTime(2026, 12, 6, 0, 0, 0, DateTimeKind.Utc)));
}

public class RobotsTests
{
    [Fact]
    public void Longest_match_wildcards_and_crawl_delay()
    {
        var r = Robots.Parse("User-agent: *\nDisallow: /talk/index.php?action=search\nAllow: /talk/\nDisallow: /*.pdf$\nCrawl-delay: 10\n\nUser-agent: BadBot\nDisallow: /\n");
        const string ua = "Mozilla/5.0 Chrome/158";
        Assert.True(r.Allows(ua, "/talk/index.php/board,1.0.html"));
        Assert.False(r.Allows(ua, "/talk/index.php?action=search2"));
        Assert.False(r.Allows(ua, "/files/a.pdf"));
        Assert.True(r.Allows(ua, "/files/a.pdf?x"));
        Assert.Equal(10, r.CrawlDelay(ua));
        Assert.False(r.Allows("BadBot/1.0", "/talk/"));
        Assert.True(Robots.AllowAll().Allows(ua, "/anything"));
        Assert.True(Robots.Parse("User-agent: *\nDisallow:\n").Allows(ua, "/x"));
    }
}

public class CookieJarTests
{
    private static readonly DateTimeOffset Now = new(2026, 12, 6, 0, 0, 0, TimeSpan.Zero);
    private static readonly Uri Www = new("https://www.forum.test/talk/index.php?action=login");

    [Fact]
    public void Bare_domain_cookies_reach_www_and_respect_secure_path_expiry()
    {
        var jar = new CookieJar();
        jar.SetFromResponse(Www, [
            "PHPSESSID=abc123; path=/; domain=.forum.test",
            "SMFCookie11=tok; Max-Age=189216000; path=/; domain=.forum.test; secure; HttpOnly; SameSite=Lax",
            "pathonly=1; path=/other",
            "evil=1; domain=.evil.test",
        ], Now);
        Assert.Equal(3, jar.Count);
        Assert.Equal("PHPSESSID=abc123; SMFCookie11=tok", jar.HeaderFor(new Uri("https://www.forum.test/talk/index.php"), Now));
        Assert.Equal("PHPSESSID=abc123", jar.HeaderFor(new Uri("http://forum.test/talk/"), Now));
        Assert.Equal("pathonly=1", jar.HeaderFor(new Uri("https://www.forum.test/other/x"), Now)!.Split("; ")[0]);
        Assert.Null(jar.HeaderFor(new Uri("https://notforum.test/"), Now));
        Assert.Equal(1, jar.All.Count(c => c.Name == "SMFCookie11"));
        var later = jar.HeaderFor(new Uri("https://www.forum.test/talk/"), Now.AddYears(7)) ?? "";
        Assert.DoesNotContain("SMFCookie11", later); // ~6-year Max-Age has passed
    }

    [Fact]
    public void Deletion_and_replacement_and_json_round_trip()
    {
        var jar = new CookieJar();
        jar.SetFromResponse(Www, ["a=1; path=/; domain=.forum.test"], Now);
        jar.SetFromResponse(Www, ["a=2; path=/; domain=.forum.test"], Now);
        Assert.Equal("a=2", jar.HeaderFor(Www, Now));
        var copy = new CookieJar();
        copy.LoadJson(jar.ToJson(), Now);
        Assert.Equal("a=2", copy.HeaderFor(Www, Now));
        jar.SetFromResponse(Www, ["a=deleted; expires=Thu, 01-Jan-1970 00:00:01 GMT; path=/; domain=.forum.test"], Now);
        Assert.Equal(0, jar.Count);
        Assert.Equal($"a={Fingerprint.Of("2")}", copy.Describe()); // fingerprints, never values
    }
}

public class RedactTests
{
    [Fact]
    public void Page_redaction_is_byte_exact_for_invalid_utf8()
    {
        var reg = new SecretRegistry();
        reg.Add("abcdefghi");
        var red = new PageRedactor(reg);
        byte[] body = [(byte)'x', 0xFF, 0xFE, 0x80, .. Encoding.ASCII.GetBytes(" ;abcdefghi=0123456789abcdef0123456789abcdef var smf_session_id = \"s3cr3t\"; "), 0xC3];
        var (bytes, changed) = red.Redact(body);
        Assert.True(changed);
        Assert.Equal(new byte[] { (byte)'x', 0xFF, 0xFE, 0x80 }, bytes[..4]);
        Assert.Equal(0xC3, bytes[^1]);
        var text = Encoding.Latin1.GetString(bytes);
        Assert.DoesNotContain("abcdefghi", text);
        Assert.DoesNotContain("s3cr3t", text);
        var (same, changed2) = red.Redact([0xFF, 0x41, 0x80]);
        Assert.False(changed2);
        Assert.Equal(new byte[] { 0xFF, 0x41, 0x80 }, same);
    }

    [Fact]
    public void Page_redaction_keeps_post_text_that_log_redaction_would_hide()
    {
        var reg = new SecretRegistry();
        const string post = "Cookie: chocolate chip. password = hunter22 is a joke";
        Assert.Equal(post, Encoding.Latin1.GetString(new PageRedactor(reg).Redact(Encoding.Latin1.GetBytes(post)).Bytes));
        var logged = new LogRedactor(reg).Redact(post);
        Assert.DoesNotContain("chocolate", logged);
    }

    [Fact]
    public void Log_redaction_patterns_and_registry()
    {
        var reg = new SecretRegistry();
        reg.Add("tok");          // too short: ignored
        reg.Add("supersecretvalue");
        var r = new LogRedactor(reg);
        var s = r.Redact("PHPSESSID=abc; x supersecretvalue ;sess12345=0123456789abcdef0123456789abcdef sesc=99 Set-Cookie: a=b <input type=\"hidden\" name=\"q\" value=\"v\"> passwrd=pw tok");
        Assert.DoesNotContain("supersecretvalue", s);
        Assert.DoesNotContain("0123456789abcdef0123456789abcdef", s);
        Assert.DoesNotContain("PHPSESSID=abc", s);
        Assert.DoesNotContain("sesc=99", s);
        Assert.DoesNotContain("value=\"v\"", s);
        Assert.EndsWith("tok", r.Redact("short tok"));
        Assert.Equal("user=a&passwrd=[REDACTED]", r.Redact("user=a&passwrd=hunter2"));
    }

    [Fact]
    public void Fingerprint_is_short_and_stable()
    {
        Assert.Equal(6, Fingerprint.Of("x").Length);
        Assert.Equal(Fingerprint.Of("abc"), Fingerprint.Of("abc"));
    }
}
