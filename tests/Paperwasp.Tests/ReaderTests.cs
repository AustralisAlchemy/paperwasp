using System.Net;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.TestHost;
using Paperwasp.App;

namespace Paperwasp.Tests;

/// <summary>The local reader (milestone 10) over a crawled fake forum, served in memory (TestServer: no sockets).</summary>
public sealed class ReaderTests
{
    private const string Evil = """
        Look: <script>alert(1)</script><img src="http://evil.example/x.png" alt="x"> <a href="https://www.forum.test/talk/index.php/topic,3001.msg3001070.html#msg3001070">that post</a>
        <iframe src="https://video.example/embed/x"></iframe> <b onclick="steal()">bold claim</b> <a href="javascript:alert(1)">js</a>
        <img src="https://www.forum.test/talk/Smileys/default/smiley.gif" alt=":)" class="smiley"> mephedrone synthesis
        """;

    private sealed class Reader : IDisposable
    {
        public required CrawlRig Rig { get; init; }
        public required SyncWorld World { get; init; }
        public required WebApplication App { get; init; }
        public required HttpClient Client { get; init; }
        public required ReaderState State { get; init; }
        public string Get(string url) => Client.GetStringAsync(url).GetAwaiter().GetResult();
        public HttpResponseMessage Send(HttpRequestMessage m) => Client.SendAsync(m).GetAwaiter().GetResult();
        public void Dispose()
        {
            Client.Dispose();
            App.DisposeAsync().AsTask().GetAwaiter().GetResult();
            State.Dispose();
            Rig.Dispose();
        }
    }

    private static Reader Open(Action<CrawlRig, SyncWorld>? afterCrawl = null)
    {
        var (rig, w) = SyncTests.Crawled(world => world.Bodies[3002001] = Evil);
        afterCrawl?.Invoke(rig, w);
        var state = new ReaderState(rig.Config, _ => { });
        state.Refresh();
        var app = ReaderApp.Build(rig.Config, state, 0, b => b.WebHost.UseTestServer());
        app.StartAsync().GetAwaiter().GetResult();
        var client = app.GetTestClient();
        return new Reader { Rig = rig, World = w, App = app, Client = client, State = state };
    }

    [Fact]
    public void Browses_boards_topics_posts_and_members_read_only()
    {
        using var r = Open();
        var home = r.Send(new HttpRequestMessage(HttpMethod.Get, "/"));
        Assert.Equal(HttpStatusCode.OK, home.StatusCode);
        Assert.Contains("default-src 'self'", home.Headers.GetValues("Content-Security-Policy").Single());
        var html = home.Content.ReadAsStringAsync().GetAwaiter().GetResult();
        Assert.Contains("Pharmacology", html);
        Assert.Contains("href=\"/board/25\"", html);
        Assert.DoesNotContain("Elsewhere", html); // a redirect board: never archived

        var board = r.Get("/board/3");                          // newest last post first, as on the forum
        Assert.True(board.IndexOf("Topic 3060", StringComparison.Ordinal) < board.IndexOf("Topic 3059", StringComparison.Ordinal));
        Assert.Contains("Topic 3001", r.Get("/board/3?page=2"));
        var topic = r.Get("/topic/3001");
        Assert.Contains("id=\"msg3001001\"", topic);
        Assert.Contains("id=\"msg3001050\"", topic);
        Assert.DoesNotContain("id=\"msg3001051\"", topic);       // 50 per page
        Assert.Contains("href=\"/topic/3001?page=3\"", topic);
        Assert.Contains("id=\"msg3001120\"", r.Get("/topic/3001?page=3"));

        var post = r.Send(new HttpRequestMessage(HttpMethod.Get, "/post/3001070"));
        Assert.Equal(HttpStatusCode.Redirect, post.StatusCode);
        Assert.Equal("/topic/3001?page=2#msg3001070", post.Headers.Location!.OriginalString);

        Assert.Contains("Someone", r.Get("/member/5"));
        Assert.Contains("Someone", r.Get("/members?q=some"));
        Assert.Equal(HttpStatusCode.NotFound, r.Send(new HttpRequestMessage(HttpMethod.Get, "/topic/999999")).StatusCode);
        Assert.Equal(HttpStatusCode.MethodNotAllowed, r.Send(new HttpRequestMessage(HttpMethod.Post, "/")).StatusCode);
        var rebound = new HttpRequestMessage(HttpMethod.Get, "/");
        rebound.Headers.Host = "attacker.example";
        Assert.Equal(HttpStatusCode.MisdirectedRequest, r.Send(rebound).StatusCode);
        var fav = r.Send(new HttpRequestMessage(HttpMethod.Get, "/favicon.ico"));
        Assert.Equal(HttpStatusCode.OK, fav.StatusCode);
        Assert.Equal("image/x-icon", fav.Content.Headers.ContentType!.MediaType);
        Assert.True(fav.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult().Length > 1000);
        Assert.Empty(r.Rig.Forum.Requests); // the reader never contacts the forum
    }

    [Fact]
    public void Post_html_is_sanitised_and_loads_nothing_from_other_sites()
    {
        using var r = Open();
        var page = r.Get("/topic/3002");
        var start = page.IndexOf("id=\"msg3002001\"", StringComparison.Ordinal);
        var post = page[start..page.IndexOf("</article>", start, StringComparison.Ordinal)];
        Assert.DoesNotContain("<script", post);
        Assert.DoesNotContain("<img", post);
        Assert.DoesNotContain("<iframe", post);
        Assert.DoesNotContain("onclick", post);
        Assert.DoesNotContain("javascript:", post);
        Assert.Contains("[image: http://evil.example/x.png]", post);
        Assert.Contains("[embedded: https://video.example/embed/x]", post);
        Assert.Contains("href=\"/post/3001070\"", post);       // forum links point at the local copy
        Assert.Contains(":)", post);                           // smileys become their text
        Assert.Contains("<b>bold claim</b>", post);
        Assert.Contains("rel=\"noopener noreferrer nofollow\"", post);
    }

    [Fact]
    public void Search_finds_words_substrings_and_authors_safely()
    {
        using var r = Open();
        var words = r.Get("/search?q=mephedrone");
        Assert.Contains("1 post(s) found", words);
        Assert.Contains("<mark>mephedrone</mark>", words);
        Assert.Contains("href=\"/post/3002001\"", words);
        Assert.Contains("1 post(s) found", r.Get("/search?q=phedro&mode=contains"));
        Assert.Contains("0 post(s) found", r.Get("/search?q=mephedrone&board=25"));
        Assert.Contains("1 post(s) found", r.Get("/search?q=mephedrone&board=3"));
        Assert.Contains("1 post(s) found", r.Get("/search?q=meph*"));
        Assert.Contains("0 post(s) found", r.Get("/search?q=mephedrone+-synthesis"));
        Assert.Contains("post(s) found", r.Get("/search?author=Someone"));
        Assert.Contains("1 post(s) found", r.Get("/search?q=mephedrone&topic=3002"));
        Assert.Contains("0 post(s) found", r.Get("/search?q=mephedrone&topic=3001"));
        // what was typed can't break the query or the page
        Assert.Contains("found", r.Get("/search?q=%22unterminated+AND+OR+NEAR("));
        Assert.DoesNotContain("<script>alert", r.Get("/search?q=%3Cscript%3Ealert(1)%3C/script%3E"));
        Assert.Contains("at least 3 characters", r.Get("/search?q=ab&mode=contains"));
    }

    [Fact]
    public void Shows_versions_and_missing_posts_after_a_sync()
    {
        using var r = Open((rig, w) =>
        {
            w.Bodies[3003001] = "Changed later.";
            w.Msgs[3001].Remove(3001070);
            rig.Clock.Advance(TimeSpan.FromDays(7));
            var s = CliNetTests.Run(rig, CliNetTests.HostFor(rig), "sync", "--no-backup");
            Assert.True(s.Code == 0, s.Out + s.Err);
        });
        var history = r.Get("/post/3003001/history");
        Assert.Contains("Version 2", history);
        Assert.Contains("Changed later.", history);
        Assert.Contains("render", history);
        Assert.Contains("2 versions", r.Get("/topic/3003"));
        var missing = r.Get("/missing");
        Assert.Contains("possibly deleted or hidden", missing);
        Assert.Contains("href=\"/post/3001070\"", missing);
        Assert.Contains("possibly deleted or hidden", r.Get("/topic/3001?page=2"));
    }

    [Fact]
    public void Index_updates_only_what_changed_and_queries_are_quoted()
    {
        Assert.Equal("\"foo\" AND \"bar baz\" AND \"pre\"* NOT \"no\"", SearchIndex.WordsQuery("foo \"bar baz\" pre* -no"));
        Assert.Null(SearchIndex.WordsQuery("-only"));
        Assert.Null(SearchIndex.ContainsQuery("ab"));
        Assert.Equal("\"2C-B\"", SearchIndex.ContainsQuery("2C-B"));

        using var r = Open();
        using var c = Paperwasp.Storage.Db.OpenReadOnly(Paperwasp.Crawl.RunContext.ArchivePath(r.Rig.Config));
        Assert.Equal(0, r.State.WithIndex(i => i!.Update(c)));
    }
}
