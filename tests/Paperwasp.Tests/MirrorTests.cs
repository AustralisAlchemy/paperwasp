using Paperwasp.Crawl;
using Paperwasp.Mirror;
using Paperwasp.Storage;
using static Paperwasp.Tests.CliNetTests;

namespace Paperwasp.Tests;

/// <summary>The offline mirror (milestone 8b): its allowlist, the page rewriting, and the downloader against the fake forum.</summary>
public class MirrorTests
{
    private const string B = TestKit.Base;
    private const string Smiley = "https://www.forum.test/talk/Smileys/default/smiley.gif";
    private const string Body = $"""
        Hi <img src="{Smiley}" alt=":)" class="smiley"> see <a href="{B}/topic,3001.msg3001070.html#msg3001070">that post</a>
        and <img src="http://evil.example/x.png" alt=""> <script>alert(1)</script><b onmouseover="x()">bold</b>
        <a href="{B}?action=profile;u=5">Someone</a> <iframe src="https://video.example/embed/1"></iframe>
        """;

    private static (CrawlRig Rig, SyncWorld World) World() => SyncTests.Crawled(w =>
    {
        w.Bodies[3002001] = Body;
        w.Footers[3003001] = PostsParserTests.Footer(70, "notes.pdf", "78.26 KB<br>downloaded 58 times");
    });

    private static string Dir(CrawlRig rig) => Path.Combine(rig.Config.Paths.DataDir, "mirror");
    private static string Read(CrawlRig rig, string rel) => File.ReadAllText(Path.Combine(Dir(rig), rel));

    [Fact]
    public void Allowlist_takes_only_static_forum_files_known_attachments_and_extra_urls()
    {
        var cfg = TestKit.Config();
        var a = new MirrorAllowlist(cfg, new HashSet<long> { 70 });
        Assert.Equal("https://www.forum.test/talk/Themes/default/css/index.css", a.Normalise("https://www.forum.test/talk/Themes/default/css/index.css?smf217_1792988844"));
        Assert.Equal(Smiley, a.Normalise("http://forum.test/talk/Smileys/default/smiley.gif"));       // bare host, http
        Assert.Equal("https://www.forum.test/talk/Themes/default/fonts/a.woff2", a.Normalise("../fonts/a.woff2", "https://www.forum.test/talk/Themes/default/css/index.css"));
        Assert.Equal("https://www.forum.test/vesp.png", a.Normalise("https://www.forum.test/vesp.png")); // extra_paths
        foreach (var bad in new[]
                 {
                     B, B + "?action=dlattach;attach=70", "https://www.forum.test/talk/Themes/x.php", "https://www.forum.test/talk/Themes/a.css?v=1",
                     "https://www.forum.test/talk/Themes/../Settings.php", "https://www.forum.test/talk/Themes/a%2Fb.css", "https://www.forum.test/talk/Sources/x.png",
                     "https://www.forum.test:8443/talk/Themes/a.png", "https://evil.example/talk/Themes/a.png", "https://www.forum.test/talk/Themes//a.png",
                     "https://www.forum.test/talk/Themes/a.html",
                 })
            Assert.Null(a.Normalise(bad));
        a.Check(B + "?action=dlattach;attach=70");
        Assert.Throws<Refused>(() => a.Check(B + "?action=dlattach;attach=71"));
        Assert.Throws<Refused>(() => a.Check(B + "?action=dlattach;attach=70;thumb"));
        Assert.Throws<Refused>(() => a.Check(B + "?action=dlattach;topic=1.0;attach=70"));
        a.Check("https://ajax.googleapis.com/ajax/libs/jquery/3.6.3/jquery.min.js");
        Assert.Throws<Refused>(() => a.Check("https://ajax.googleapis.com/ajax/libs/jquery/3.7.0/jquery.min.js"));
        Assert.Equal(70, a.AttachmentId(B + "?action=dlattach;topic=3003.0;attach=70;image"));
        Assert.Equal("CON_.txt".Length, MirrorBuilder.SafeName("CON_.txt").Length);
        Assert.Equal("_CON.txt", MirrorBuilder.SafeName("CON.txt"));
        Assert.Equal("a_b_.pdf", MirrorBuilder.SafeName("a:b?.pdf"));
    }

    [Fact]
    public void Pages_only_writes_a_browsable_copy_without_any_request()
    {
        var (rig, _) = World();
        using var _r = rig;
        var (code, output, err) = Run(rig, HostFor(rig), "mirror", "--pages-only");
        Assert.True(code == 0, output + err);
        Assert.Empty(rig.Forum.Requests);
        var index = Read(rig, "index.html");
        Assert.Contains("href=\"boards/3-0.html\"", index);
        Assert.DoesNotContain("<script", index);
        Assert.Contains("Offline copy made by Paperwasp", index);
        Assert.Contains("href=\"../topics/3001-0.html\"", Read(rig, "boards/3-0.html"));
        var topic = Read(rig, "topics/3002-0.html");
        Assert.DoesNotContain("<script", topic);
        Assert.DoesNotContain("onmouseover", topic);
        Assert.DoesNotContain("<iframe", topic);
        Assert.DoesNotContain("evil.example/x.png\"", topic.Replace("href=\"http://evil.example/x.png\"", ""));
        Assert.Contains("[image: http://evil.example/x.png]", topic);
        Assert.Contains("[embedded: https://video.example/embed/1]", topic);
        Assert.Contains("href=\"../topics/3001-50.html#msg3001070\"", topic);   // a msg link to the mirrored page holding it
        Assert.Contains($"href=\"{B}?action=profile;u=5\"", topic);             // profiles stay live links
        Assert.Contains(":)", topic);                                           // a smiley not downloaded: its text
        Assert.DoesNotContain("action=pm", topic);                              // the account's own links are gone
        // the attachment isn't downloaded: its link stays on the forum
        Assert.Contains($"href=\"{B}?action=dlattach;attach=70\"", Read(rig, "topics/3003-0.html"));
        var dry = Run(rig, HostFor(rig), "mirror", "--dry-run");
        Assert.Contains("to download: 3 file(s)", dry.Out);
        Assert.Empty(rig.Forum.Requests);
    }

    [Fact]
    public void Downloads_files_and_attachments_then_links_them_locally()
    {
        var (rig, _) = World();
        using var _r = rig;
        rig.Forum.Routes[Smiley] = _ => FakeForum.Html(200, "GIF89a", "image/gif");
        rig.Forum.Routes["https://www.forum.test/vesp.png"] = _ => FakeForum.Html(200, "PNG", "image/png");
        rig.Forum.Routes[B + "?action=dlattach;attach=70"] = _ => FakeForum.Html(200, "%PDF-1.4 notes", "application/pdf");
        var (code, output, err) = Run(rig, HostFor(rig), "mirror", "--connections", "1");
        Assert.True(code == 0, output + err);
        var urls = rig.Forum.Requests.Select(r => r.Url).ToList();
        Assert.Equal(new[] { Smiley, "https://www.forum.test/vesp.png", B, B + "?action=dlattach;attach=70" }.Order(), urls.Order());
        Assert.Equal("%PDF-1.4 notes", File.ReadAllText(Path.Combine(Dir(rig), "attachments", "70", "notes.pdf")));
        Assert.Contains("href=\"../attachments/70/notes.pdf\"", Read(rig, "topics/3003-0.html"));
        Assert.Contains("src=\"../talk/Smileys/default/smiley.gif\"", Read(rig, "topics/3002-0.html"));
        Assert.Contains("3 file(s) ok", output);
        // everything is there: a second run sends nothing
        rig.Forum.Requests.Clear();
        Assert.Equal(0, Run(rig, HostFor(rig), "mirror").Code);
        Assert.Empty(rig.Forum.Requests);
    }

    [Fact]
    public void A_missing_file_is_noted_a_server_error_is_retried_and_a_guest_page_stops_the_run()
    {
        var (rig, _) = World();
        using var _r = rig;
        rig.Forum.Routes[Smiley] = _ => FakeForum.Html(404, "nope", "text/plain");
        var tries = 0;
        rig.Forum.Routes["https://www.forum.test/vesp.png"] = _ => ++tries < 2 ? FakeForum.Html(500, "oops", "text/plain") : FakeForum.Html(200, "PNG", "image/png");
        rig.Forum.Routes[B + "?action=dlattach;attach=70"] = _ => FakeForum.Html(200, FakeForum.Page(0, "a", "b", "<p>Guest</p>"));
        var (code, output, err) = Run(rig, HostFor(rig), "mirror", "--connections", "1");
        Assert.Equal(3, code);
        Assert.Contains("guest page", output + err);
        Assert.Equal(2, tries);
        using var store = new MirrorStore(Dir(rig));
        Assert.Equal("missing", store.Assets("url = $u", ("$u", Smiley)).Single().Status);
        Assert.Equal("ok", store.Assets("url = 'https://www.forum.test/vesp.png'").Single().Status);
        Assert.Equal("pending", store.Assets("kind = 'attachment'").Single().Status);
        Assert.True(rig.Clock.TotalSlept >= 60); // the server error paused the downloads (back-off)
    }

    [Fact]
    public void A_firewall_page_stops_the_run_and_options_are_checked()
    {
        var (rig, _) = World();
        using var _r = rig;
        rig.Forum.Routes[Smiley] = _ => FakeForum.Html(403, "<html>Access denied</html>");
        var (code, output, err) = Run(rig, HostFor(rig), "mirror", "--connections", "1", "--no-attachments");
        Assert.Equal(3, code);
        Assert.Contains("firewall", output + err);
        Assert.Equal(2, Run(rig, HostFor(rig), "mirror", "--connections", "5").Code);
        Assert.Equal(2, Run(rig, HostFor(rig), "mirror", "--gap", "0.1-1").Code);
    }

    [Fact]
    public void Live_mirror_builds_pages_during_crawl_and_downloads_assets_after()
    {
        using var rig = new CrawlRig();
        var w = new SyncWorld();
        w.Bodies[3002001] = $"Hi <img src=\"{Smiley}\" alt=\":)\" class=\"smiley\">";
        w.Footers[3003001] = PostsParserTests.Footer(70, "notes.pdf", "78.26 KB<br>downloaded 58 times");
        w.Install(rig.Forum);
        rig.Forum.Routes[Smiley] = _ => FakeForum.Html(200, "GIF89a", "image/gif");
        rig.Forum.Routes["https://www.forum.test/vesp.png"] = _ => FakeForum.Html(200, "PNG", "image/png");
        rig.Forum.Routes[B + "?action=dlattach;attach=70"] = _ => FakeForum.Html(200, "%PDF-1.4 live", "application/pdf");

        Assert.Equal(0, Run(rig, HostFor(rig), "recon", "--no-feed").Code);
        var (code, output, err) = Run(rig, HostFor(rig), "crawl", "--board", "3", "--mirror");
        Assert.True(code == 0, output + err);
        Assert.Contains("Live mirror:", output);
        Assert.True(File.Exists(Path.Combine(Dir(rig), "index.html")));
        Assert.True(File.Exists(Path.Combine(Dir(rig), "boards", "3-0.html")));
        Assert.Contains("src=\"../talk/Smileys/default/smiley.gif\"", Read(rig, "topics/3002-0.html"));
        Assert.Contains("href=\"../attachments/70/notes.pdf\"", Read(rig, "topics/3003-0.html"));
        Assert.Equal("%PDF-1.4 live", File.ReadAllText(Path.Combine(Dir(rig), "attachments", "70", "notes.pdf")));
    }
}
