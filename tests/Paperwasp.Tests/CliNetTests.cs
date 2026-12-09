using Paperwasp.Cli;
using Paperwasp.Crawl;
using Paperwasp.Net;
using Paperwasp.Storage;
using Paperwasp.Sys;

namespace Paperwasp.Tests;

public class CliNetTests
{
    internal static string WriteConfig(CrawlRig rig)
    {
        var path = rig.Dir.File("config.toml");
        File.WriteAllText(path, $"""
            [forum]
            base_url = "{TestKit.Base}"
            username = "testuser"
            display_name = "Tester"
            member_id = 7482

            [paths]
            data_dir = '{rig.Dir.Path}'
            backup_dir = '{rig.Dir.Path}\backup'
            foreign_locks = []
            cookie_file = '{rig.Config.Paths.CookieFile}'

            [mirror]
            extra_paths = ["/vesp.png"]
            """);
        return path;
    }

    internal static Host HostFor(CrawlRig rig, string answer = "yes", bool redirected = false, string? env = null, bool standing = false, StringWriter? gateOut = null) => new()
    {
        Core = rig.Host,
        Gate = _ => new Gate(new StringReader(answer + "\n"), gateOut ?? new StringWriter(), redirected, _ => env, standing),
        HandleCtrlC = false,
    };

    internal static (int Code, string Out, string Err) Run(CrawlRig rig, Host host, params string[] args)
    {
        var o = new StringWriter();
        var e = new StringWriter();
        var code = Commands.Run(["--config", WriteConfig(rig), .. args], o, e, host);
        return (code, o.ToString(), e.ToString());
    }

    [Fact]
    public void Login_test_dry_run_sends_nothing()
    {
        using var rig = new CrawlRig();
        var (code, output, _) = Run(rig, HostFor(rig), "login-test", "--dry-run");
        Assert.Equal(0, code);
        Assert.Contains("No saved session", output);
        Assert.Contains("?action=login2", output);
        Assert.Contains("At most 5 requests", output);
        Assert.Contains("Dry run: nothing sent.", output);
        Assert.Empty(rig.Forum.Requests);
        Assert.False(File.Exists(RunContext.RawPath(rig.Config)));
    }

    [Fact]
    public void Login_test_logs_in_keeps_all_five_exchanges_and_saves_the_session()
    {
        using var rig = new CrawlRig();
        var gateOut = new StringWriter();
        var (code, output, _) = Run(rig, HostFor(rig, gateOut: gateOut), "login-test");
        Assert.Equal(0, code);
        Assert.Contains("about 5 request(s)", gateOut.ToString());
        Assert.Contains("Logged in as member 7482 (fresh login)", output);
        Assert.Contains("completed", output);
        Assert.Equal(5, rig.Forum.Requests.Count);
        Assert.True(File.Exists(rig.Config.Paths.CookieFile));
        Assert.DoesNotContain(FakeForum.Password, output);
        using (var raw = new RawStore(RunContext.RawPath(rig.Config), new SecretRegistry()))
        {
            Assert.Equal(["login_page", "login_page", "login_post", "login_check", "board_index"], raw.Iterate().Select(r => r.Kind));
            var post = raw.Iterate(kinds: ["login_post"]).Single();
            Assert.Equal(302, post.Status);
            Assert.DoesNotContain("PHPSESSID=sess", post.HeadersJson);
        }
        Assert.DoesNotContain(FakeForum.Password, string.Join("\n", Directory.GetFiles(RunContext.LogDir(rig.Config)).Select(File.ReadAllText)));

        // second time: the saved session is checked with one request
        var dry = Run(rig, HostFor(rig), "login-test", "--dry-run");
        Assert.Contains("checks the saved session", dry.Out);
        var again = Run(rig, HostFor(rig), "login-test");
        Assert.Equal(0, again.Code);
        Assert.Contains("(saved session)", again.Out);
        Assert.Equal(6, rig.Forum.Requests.Count);
        var status = Run(rig, HostFor(rig), "status");
        Assert.Contains("Raw store: 6 responses", status.Out);
        Assert.Contains("login-test", status.Out);
    }

    [Fact]
    public void Networked_commands_need_a_yes()
    {
        using var rig = new CrawlRig();
        Assert.Equal(1, Run(rig, HostFor(rig, answer: "no"), "login-test").Code);
        var gateOut = new StringWriter();
        Assert.Equal(1, Run(rig, HostFor(rig, redirected: true, gateOut: gateOut), "recon").Code);
        Assert.Contains("input is redirected", gateOut.ToString());
        var g2 = new StringWriter();
        Assert.Equal(1, Run(rig, HostFor(rig, redirected: true, env: "yes", standing: false, gateOut: g2), "recon").Code);
        Assert.Contains("no standing permission", g2.ToString());
        Assert.Empty(rig.Forum.Requests);
    }

    [Fact]
    public void Recon_parses_pasted_urls_and_fetches_the_plan()
    {
        using var rig = new CrawlRig();
        var feedUrl = TestKit.Base + "?action=.xml;type=smf;sa=recent;limit=255";
        rig.Forum.Routes[feedUrl] = _ => FakeForum.Html(200, "<?xml version=\"1.0\" encoding=\"UTF-8\"?><smf:xml-feed xmlns:smf=\"http://www.simplemachines.org/\"></smf:xml-feed>", "text/xml; charset=UTF-8");
        string[] args =
        [
            "recon",
            "--url", TestKit.Base + "/topic,369.msg54230231.html#msg54230231",
            "--url", "http://forum.test/talk/index.php/board,3.50.html",
            "--url", TestKit.Base + "/topic,5.new.html#new",
            "--url", TestKit.Base + "?action=logout",
        ];
        var dry = Run(rig, HostFor(rig), [.. args, "--dry-run"]);
        Assert.Equal(0, dry.Code);
        Assert.Contains("topic_msg 369.msg54230231", dry.Out);
        Assert.Contains("GET https://www.forum.test/talk/index.php/board,3.50.html", dry.Out);
        Assert.Contains("refused: " + TestKit.Base + "/topic,5.new.html#new", dry.Out);
        Assert.Contains("forbidden action 'logout'", dry.Out);
        Assert.Contains("4 page(s); at most 8 requests", dry.Out);
        Assert.Empty(rig.Forum.Requests);

        var real = Run(rig, HostFor(rig), args);
        Assert.Equal(0, real.Code);
        var urls = rig.Forum.Requests.Select(r => r.Url).ToList();
        Assert.Equal(8, urls.Count); // login 5 (ends on the board index) + 2 pasted + feed
        Assert.Contains(TestKit.Base + "/topic,369.msg54230231.html", urls);
        Assert.Contains(feedUrl, urls);
        Assert.DoesNotContain(urls, u => u.Contains("logout", StringComparison.Ordinal) || u.Contains(".new", StringComparison.Ordinal));
        Assert.Contains("200 valid", real.Out);

        var report = Run(rig, HostFor(rig), "recon", "--report");
        Assert.Equal(0, report.Code);
        Assert.Contains("topic,369.msg54230231.html -> 200 valid", report.Out);
        Assert.Contains("2.1.7", report.Out);
        // milestone 3: what the stored pages say
        Assert.Contains("2 categories, 3 top-level boards (1 redirect), 1 child boards", report.Out);
        Assert.Contains("board 3    Chemistry: 259 topics, 2,217 posts (index 269/2,257 incl. children)", report.Out);
        Assert.Contains("board 47   Elsewhere: redirect board, 129,001 clicks", report.Out);
        Assert.Contains("Listing pages at 50 per page: 9", report.Out);
        Assert.Contains("Last-post times: 2 of 2 parse", report.Out);
        Assert.Contains("topic 'Topic 369', served start 0", report.Out);
        Assert.Contains("msg 54230231 not on it", report.Out);
        Assert.Contains("board 'Board 3', page 1 of 1", report.Out);
        Assert.Contains("feed with no posts", report.Out);
    }

    [Fact]
    public void Recon_url_parsing_rules()
    {
        var policy = new AllowlistPolicy(TestKit.Config());
        Assert.Equal(Request.TopicMsg(369, 54230231), Recon.Parse(policy, TestKit.Base + "/topic,369.msg54230231.html#msg54230231").Request);
        Assert.Equal(Request.Topic(3809, 100), Recon.Parse(policy, "https://forum.test/talk/index.php/topic,3809.100.html").Request);
        Assert.NotNull(Recon.Parse(policy, TestKit.Base + "/topic,5.new.html").Refusal);
        Assert.NotNull(Recon.Parse(policy, TestKit.Base + "/topic,5.25.html").Refusal); // not aligned
        Assert.NotNull(Recon.Parse(policy, TestKit.Base + "/board,47.0.html").Refusal); // redirect board
        Assert.NotNull(Recon.Parse(policy, TestKit.Base + "?action=login").Refusal);
        Assert.NotNull(Recon.Parse(policy, "https://elsewhere.example/talk/index.php").Refusal);
        Assert.NotNull(Recon.Parse(policy, "topic,5.0.html").Refusal);
        Assert.False(policy.AllowTopicMsg); // restored after parsing
    }

    [Fact]
    public void Status_and_raw_verify_without_data()
    {
        using var rig = new CrawlRig();
        var s = Run(rig, HostFor(rig), "status");
        Assert.Equal(0, s.Code);
        Assert.Contains("No data yet", s.Out);
        Assert.Equal(1, Run(rig, HostFor(rig), "raw", "verify").Code);
    }

    [Fact]
    public void Raw_verify_after_a_login_test()
    {
        using var rig = new CrawlRig();
        Run(rig, HostFor(rig), "login-test");
        var v = Run(rig, HostFor(rig), "raw", "verify");
        Assert.Equal(0, v.Code);
        Assert.Contains("Raw store OK", v.Out);
    }
}
