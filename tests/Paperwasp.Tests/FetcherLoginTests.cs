using System.Net;
using Paperwasp.Net;

namespace Paperwasp.Tests;

public class LoginTests
{
    private static readonly string B = TestKit.Base;

    [Fact]
    public void Fresh_login_takes_five_requests_like_a_browser()
    {
        using var rig = TestKit.MakeRig();
        var r = rig.Login.Ensure();
        Assert.Equal(RClass.Valid, r.Class);
        Assert.Equal(7482, r.MemberId);
        Assert.Equal(
            [$"GET {B}?action=login", $"GET {B}?action=login", $"POST {B}?action=login2", $"GET {B}?action=login2;sa=check;member=7482", $"GET {B}"],
            rig.Forum.Requests.Select(q => $"{q.Method} {q.Url}"));
        Assert.Null(rig.Forum.Requests[0].Cookie);          // first visit carries no cookie
        Assert.NotNull(rig.Forum.Requests[1].Cookie);       // second visit has the session cookie
        Assert.Equal(5, rig.Hook.Records.Count);            // every exchange kept, incl. redirect hops
        Assert.True(rig.CookieStore.Exists);                // jar saved with DPAPI
        Assert.Contains(rig.Fetcher.Jar.All, c => c.Name == "SMFCookie11");
    }

    [Fact]
    public void Posting_the_first_cookieless_form_fails_as_on_the_real_forum()
    {
        // The quirk the double page load works around (A-LOGIN-5), shown on the fake forum itself.
        using var rig = TestKit.MakeRig();
        var page = rig.Fetcher.Fetch(Request.LoginPage());
        rig.Fetcher.Jar.Clear(); // as if the cookie hadn't been kept
        var form = rig.Login.BuildForm(page.Text, FakeForum.Username, FakeForum.Password);
        var r = rig.Fetcher.Fetch(Request.LoginPost(), form);
        Assert.Equal(403, r.Status);
    }

    [Fact]
    public void Secrets_never_reach_the_log()
    {
        using var rig = TestKit.MakeRig();
        rig.Login.Ensure();
        var all = string.Join("\n", rig.LogLines);
        Assert.DoesNotContain(FakeForum.Password, all);
        foreach (var c in rig.Fetcher.Jar.All) Assert.DoesNotContain(c.Value, all);
        Assert.Contains("SMFCookie11=", all); // as a fingerprint
    }

    [Fact]
    public void Wrong_password_stops_at_once_and_is_never_retried()
    {
        using var rig = TestKit.MakeRig(storePassword: false);
        rig.Creds.Set(rig.Config.CredentialTarget, "testuser", "wrong");
        var e = Assert.Throws<CredentialError>(() => rig.Login.Ensure());
        Assert.Contains("wrong", e.Message);
        Assert.Equal(3, rig.Forum.Requests.Count);
        Assert.Equal(1, rig.Forum.FailedLogins);
    }

    [Fact]
    public void Missing_password_says_how_to_set_it()
    {
        using var rig = TestKit.MakeRig(storePassword: false);
        var e = Assert.Throws<CredentialError>(() => rig.Login.Ensure());
        Assert.Contains("paperwasp credentials set", e.Message);
        Assert.Empty(rig.Forum.Requests);
    }

    [Fact]
    public void Recovery_redirect_after_too_many_failures()
    {
        using var rig = TestKit.MakeRig(storePassword: false);
        rig.Creds.Set(rig.Config.CredentialTarget, "testuser", "wrong");
        rig.Forum.FailedLogins = 2;
        var e = Assert.Throws<CredentialError>(() => rig.Login.Ensure());
        Assert.Contains("password recovery", e.Message);
        Assert.DoesNotContain(rig.Forum.Requests, q => q.Url.Contains("reminder")); // never followed
    }

    [Fact]
    public void Two_factor_and_maintenance_logout()
    {
        using (var rig = TestKit.MakeRig())
        {
            rig.Forum.TwoFactor = true;
            Assert.Contains("two-factor", Assert.Throws<LoginError>(() => rig.Login.Ensure()).Message);
            Assert.DoesNotContain(rig.Forum.Requests, q => q.Url.Contains("logintfa"));
        }
        using (var rig = TestKit.MakeRig())
        {
            rig.Forum.MaintenanceLogout = true;
            Assert.Throws<Maintenance>(() => rig.Login.Ensure());
            Assert.DoesNotContain(rig.Forum.Requests, q => q.Url.Contains("logout"));
        }
    }

    [Fact]
    public void Saved_session_costs_one_request()
    {
        using var first = TestKit.MakeRig();
        first.Login.Ensure();
        var jar = new CookieJar();
        Assert.True(first.CookieStore.TryLoad(jar, first.Clock.UtcNow));

        using var second = TestKit.MakeRig(c => c.Paths.CookieFile = first.Config.Paths.CookieFile, forum: first.Forum, jar: jar);
        var before = first.Forum.Requests.Count;
        var r = second.Login.Ensure();
        Assert.Equal(RClass.Valid, r.Class);
        Assert.Equal(1, first.Forum.Requests.Count - before);
    }

    [Fact]
    public void Expired_saved_session_logs_in_again()
    {
        using var rig = TestKit.MakeRig();
        rig.Login.Ensure();
        rig.Forum.ExpireLogins();
        rig.Clock.Advance(TimeSpan.FromHours(1));
        var before = rig.Forum.Requests.Count;
        rig.Login.Ensure();
        Assert.Equal(1 + 5, rig.Forum.Requests.Count - before); // the check, then a full fresh login
        Assert.Equal(2, rig.Forum.Logins);
    }

    [Fact]
    public void Relogin_is_rate_limited_and_two_quick_expiries_stop()
    {
        using var rig = TestKit.MakeRig();
        rig.Login.Ensure();
        var t0 = rig.Clock.UtcNow;
        rig.Login.ReloginAfterExpiry(); // expiry right after a login: failure 1, waits out the 5 minutes
        Assert.True(rig.Clock.UtcNow - t0 >= Login.ReloginInterval);
        Assert.Equal(2, rig.Forum.Logins);
        Assert.Throws<LoginError>(() => rig.Login.ReloginAfterExpiry()); // and again at once: failure 2
    }

    [Fact]
    public void Well_spaced_expiries_reset_the_count()
    {
        using var rig = TestKit.MakeRig();
        rig.Login.Ensure();
        for (var i = 0; i < 3; i++)
        {
            rig.Clock.Advance(TimeSpan.FromMinutes(30));
            rig.Login.ReloginAfterExpiry();
        }
        Assert.Equal(4, rig.Forum.Logins);
    }
}

public class FetcherTests
{
    private static readonly string B = TestKit.Base;

    [Fact]
    public void Requests_are_paced_at_least_the_minimum_gap_apart()
    {
        using var rig = TestKit.MakeRig();
        rig.Fetcher.Fetch(Request.Board(1));
        var t = rig.Clock.Monotonic;
        rig.Fetcher.Fetch(Request.Board(2));
        Assert.InRange(rig.Clock.Monotonic - t, 3.0, 5.0);
    }

    [Fact]
    public void Refused_requests_are_never_sent()
    {
        using var rig = TestKit.MakeRig();
        Assert.Throws<Refused>(() => rig.Fetcher.Fetch(Request.Board(47)));           // redirect board
        Assert.Throws<Refused>(() => rig.Fetcher.Fetch(Request.Board(1, 7)));         // unaligned
        Assert.Throws<Refused>(() => rig.Fetcher.Fetch(Request.TopicMsg(1, 5)));      // not sync mode
        Assert.Throws<Refused>(() => rig.Fetcher.Fetch(Request.Avatar("https://elsewhere.test/a.png")));
        Assert.Empty(rig.Forum.Requests);
        Assert.Empty(rig.Hook.Records);
    }

    [Fact]
    public void Session_values_seen_on_pages_are_refused_afterwards()
    {
        using var rig = TestKit.MakeRig();
        rig.Fetcher.Fetch(Request.Board(1));
        Assert.Throws<Refused>(() => Allowlist.Check(rig.Fetcher.Policy, $"{B}?action=profile;u=1;abcdefghi=0123456789abcdef0123456789abcdef", "GET"));
    }

    [Fact]
    public void Moved_topic_stub_301_is_followed_to_the_target()
    {
        using var rig = TestKit.MakeRig();
        rig.Forum.Routes[B + "/topic,5.0.html"] = _ => FakeForum.Redirect(B + "/topic,9.0.html", 301);
        rig.Forum.Routes[B + "/topic,9.0.html"] = _ => FakeForum.MemberPage();
        var r = rig.Fetcher.Fetch(Request.Topic(5));
        Assert.Equal(Request.Topic(9), r.Request);
        Assert.Equal(RClass.Valid, r.Class);
        Assert.Single(r.PreviousHops);
        Assert.Equal(2, rig.Hook.Records.Count);
        Assert.Equal(RClass.Valid, rig.Hook.Records[0].Class);
        Assert.Equal(301, rig.Hook.Records[0].Status);
    }

    [Fact]
    public void Redirect_elsewhere_is_not_followed()
    {
        using var rig = TestKit.MakeRig();
        rig.Forum.Routes[B + "/board,3.0.html"] = _ => FakeForum.Redirect("https://elsewhere.test/");
        var r = rig.Fetcher.Fetch(Request.Board(3));
        Assert.Equal(RClass.Unexpected, r.Class);
        Assert.Equal("https://elsewhere.test/", r.RefusedLocation);
        Assert.Single(rig.Forum.Requests);
    }

    [Fact]
    public void Redirect_loops_stop_after_three_hops()
    {
        using var rig = TestKit.MakeRig();
        rig.Forum.Routes[B + "/board,3.0.html"] = _ => FakeForum.Redirect("http://forum.test/talk/index.php/board,3.0.html");
        var r = rig.Fetcher.Fetch(Request.Board(3));
        Assert.Equal(RClass.Unexpected, r.Class);
        Assert.Equal(4, rig.Forum.Requests.Count);
    }

    [Fact]
    public void Maintenance_stops_or_waits()
    {
        using (var rig = TestKit.MakeRig())
        {
            rig.Forum.Routes[B] = _ => { var m = FakeForum.Html(503, "maintenance"); m.Headers.TryAddWithoutValidation("Retry-After", "3600"); return m; };
            Assert.Throws<Maintenance>(() => rig.Fetcher.Fetch(Request.BoardIndex()));
        }
        using (var rig = TestKit.MakeRig(c => c.Backoff.WaitOnMaintenance = true))
        {
            var n = 0;
            rig.Forum.Routes[B] = _ =>
            {
                if (n++ > 0) return FakeForum.MemberPage();
                var m = FakeForum.Html(503, "maintenance");
                m.Headers.TryAddWithoutValidation("Retry-After", "1800");
                return m;
            };
            Assert.Equal(RClass.Valid, rig.Fetcher.Fetch(Request.BoardIndex()).Class);
            Assert.True(rig.Clock.TotalSlept >= 1800);
        }
        using (var rig = TestKit.MakeRig(c => c.Backoff.WaitOnMaintenance = true))
        {
            // maintenance that never ends: a few waits, then the run stops instead of waiting forever
            rig.Forum.Routes[B] = _ => { var m = FakeForum.Html(503, "maintenance"); m.Headers.TryAddWithoutValidation("Retry-After", "600"); return m; };
            var e = Assert.Throws<Maintenance>(() => rig.Fetcher.Fetch(Request.BoardIndex()));
            Assert.Contains("still in maintenance", e.Message);
            Assert.Equal(Paperwasp.Config.HardLimits.MaxMaintenanceWaits + 1, rig.Forum.Requests.Count);
        }
    }

    [Theory]
    [InlineData(403, "<html>Forbidden by firewall</html>")]
    [InlineData(429, "slow down")]
    [InlineData(200, "<html><head><title>Just a moment...</title></head><body class=\"cf-chl\"></body></html>")]
    public void Blocks_stop_the_run_and_carry_the_response(int status, string body)
    {
        using var rig = TestKit.MakeRig();
        rig.Forum.Routes[B + "/board,1.0.html"] = _ => FakeForum.Html(status, body);
        var e = Assert.Throws<Blocked>(() => rig.Fetcher.Fetch(Request.Board(1)));
        Assert.NotNull(e.Result);
        Assert.Single(rig.Hook.Records); // kept before stopping
    }

    [Fact]
    public void Page_served_to_another_member_is_blocked()
    {
        using var rig = TestKit.MakeRig();
        rig.Forum.Routes[B + "/board,1.0.html"] = _ => FakeForum.MemberPage(member: 99);
        Assert.Throws<Blocked>(() => rig.Fetcher.Fetch(Request.Board(1)));
    }

    [Fact]
    public void Transient_failures_back_off_then_succeed()
    {
        using var rig = TestKit.MakeRig();
        var n = 0;
        rig.Forum.Routes[B + "/topic,1.0.html"] = _ => n++ switch
        {
            0 => throw new HttpRequestException("connection reset"),
            1 => FakeForum.Html(500, "<!-- SHTML Wrapper - 500 Server Error -->"),
            _ => FakeForum.MemberPage(),
        };
        var r = rig.Fetcher.Fetch(Request.Topic(1));
        Assert.Equal(RClass.Valid, r.Class);
        Assert.Equal(3, rig.Hook.Records.Count);
        Assert.Equal(0, rig.Hook.Records[0].Status);
        Assert.True(rig.Clock.TotalSlept >= 60 * 0.85 + 120 * 0.85);
        Assert.Equal(0, rig.Fetcher.Backoff.Consecutive);
    }

    [Fact]
    public void Timeouts_are_transient()
    {
        using var rig = TestKit.MakeRig();
        rig.Forum.Routes[B + "/topic,1.0.html"] = _ => throw new TaskCanceledException("timed out");
        var r = rig.Fetcher.Fetch(Request.Topic(1), maxTries: 1);
        Assert.Equal(RClass.Transient, r.Class);
        Assert.Equal("timeout", r.Reason);
    }

    [Fact]
    public void A_page_that_always_fails_is_given_up_after_three_tries()
    {
        using var rig = TestKit.MakeRig();
        rig.Forum.Routes[B + "/topic,14152.0.html"] = _ => FakeForum.Html(500, "<!-- SHTML Wrapper - 500 Server Error -->");
        var r = rig.Fetcher.Fetch(Request.Topic(14152));
        Assert.Equal(RClass.Transient, r.Class);
        Assert.Equal(3, rig.Forum.Requests.Count);
        Assert.Equal(3, rig.Fetcher.Backoff.Consecutive); // giving up doesn't reset the count
    }

    [Fact]
    public void Ten_failures_in_a_row_stop_the_run()
    {
        using var rig = TestKit.MakeRig();
        rig.Forum.Intercept = _ => FakeForum.Html(502, "bad gateway");
        Assert.Throws<TooManyFailures>(() =>
        {
            for (var id = 1; id < 100; id++) rig.Fetcher.Fetch(Request.Topic(id), maxTries: 1);
        });
        Assert.Equal(10, rig.Forum.Requests.Count);
    }

    [Fact]
    public void Retry_after_is_honoured_on_transient_errors()
    {
        using var rig = TestKit.MakeRig();
        var n = 0;
        rig.Forum.Routes[B + "/topic,1.0.html"] = _ =>
        {
            if (n++ > 0) return FakeForum.MemberPage();
            var m = FakeForum.Html(502, "busy");
            m.Headers.TryAddWithoutValidation("Retry-After", "900");
            return m;
        };
        rig.Fetcher.Fetch(Request.Topic(1));
        Assert.True(rig.Clock.TotalSlept >= 900);
    }

    [Fact]
    public void Budget_and_quiet_hours()
    {
        using (var rig = TestKit.MakeRig(c => c.Limits.RequestBudget = 2))
        {
            rig.Fetcher.Fetch(Request.Board(1));
            rig.Fetcher.Fetch(Request.Board(2));
            Assert.Throws<BudgetExhausted>(() => rig.Fetcher.Fetch(Request.Board(3)));
            Assert.Equal(2, rig.Forum.Requests.Count);
        }
        // the fake clock starts 2026-12-06 00:00 UTC = 11:00 Sydney
        using (var rig = TestKit.MakeRig(c => { c.QuietHours.Start = "10:00"; c.QuietHours.End = "12:00"; c.QuietHours.Timezone = "Australia/Sydney"; }))
        {
            Assert.Throws<QuietHoursNow>(() => rig.Fetcher.Fetch(Request.Board(1)));
            Assert.Empty(rig.Forum.Requests);
        }
    }

    [Fact]
    public void Guest_page_is_classified_guest()
    {
        using var rig = TestKit.MakeRig();
        var r = rig.Fetcher.Fetch(Request.Board(1)); // no login: the fake forum serves a guest page
        Assert.Equal(RClass.Guest, r.Class);
    }

    [Fact]
    public void Nothing_is_fetched_without_being_kept()
    {
        using var rig = TestKit.MakeRig();
        rig.Hook.Fail = true;
        var e = Assert.Throws<StopRun>(() => rig.Fetcher.Fetch(Request.Board(1)));
        Assert.Contains("could not be kept", e.Message);
        Assert.Single(rig.Forum.Requests);
    }

    [Fact]
    public void Sends_the_pinned_headers_and_no_conditional_headers_for_pages()
    {
        using var rig = TestKit.MakeRig();
        HttpRequestMessage? seen = null;
        rig.Forum.Intercept = q => { seen = q; return FakeForum.MemberPage(); };
        rig.Fetcher.Fetch(Request.Board(1), etag: "\"x\"");
        Assert.Equal(rig.Config.Http.UserAgent, string.Join(" ", seen!.Headers.GetValues("User-Agent")));
        Assert.Equal("en-AU,en;q=0.9", seen.Headers.NonValidated["Accept-Language"].ToString()); // sent as written
        Assert.False(seen.Headers.Contains("If-None-Match"));
        Assert.Equal(HttpVersion.Version11, seen.Version);
    }

    [Fact]
    public void Ctrl_c_during_the_wait_interrupts()
    {
        using var rig = TestKit.MakeRig();
        using var cts = new CancellationTokenSource();
        rig.Fetcher.Cancel = cts.Token;
        rig.Fetcher.Fetch(Request.Board(1));
        cts.Cancel();
        Assert.ThrowsAny<OperationCanceledException>(() => rig.Fetcher.Fetch(Request.Board(2)));
        Assert.Single(rig.Forum.Requests);
    }

    [Fact]
    public void Real_handler_with_a_throwing_connect_callback_opens_no_socket()
    {
        var called = 0;
        var cfg = TestKit.Config();
        var handler = Fetcher.CreateHandler(cfg.Http, (_, _) => { called++; throw new InvalidOperationException("tests must not open sockets"); });
        using var f = new Fetcher(cfg, handler, new RecordingHook(), new CookieJar(), new Sys.SecretRegistry(), Sys.Log.Null(), new FakeClock(), new Random(1));
        var r = f.Fetch(Request.BoardIndex(), maxTries: 1);
        Assert.Equal(RClass.Transient, r.Class);
        Assert.Equal(1, called);
    }
}
