using System.Globalization;
using System.Net;
using System.Text;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.Extensions.Logging;
using Paperwasp.Config;
using Paperwasp.Crawl;
using Paperwasp.Storage;

namespace Paperwasp.App;

/// <summary>The search index shared by requests: refreshed on its own WAL connection so searches never block on updates.</summary>
public sealed class ReaderState(AppConfig cfg, Action<string> log) : IDisposable
{
    private readonly object _refreshGate = new();
    private volatile bool _ready;
    private string IndexPath => SearchIndex.PathFor(cfg.Paths.DataDir);
    public BodyRenderer Renderer { get; } = new(cfg.Forum.BaseUrl);
    public string ArchivePath => RunContext.ArchivePath(cfg);
    public string? IndexError { get; private set; }

    /// <summary>Brings the index up to date (first time: builds it). Safe to call from any thread without blocking searches.</summary>
    public void Refresh(Action<int, int>? progress = null)
    {
        try
        {
            using var c = Db.OpenReadOnly(ArchivePath);
            lock (_refreshGate)
            {
                using var index = new SearchIndex(IndexPath);
                _ready = true;
                var n = index.Update(c, progress);
                if (n > 0) log($"search index: {n:N0} post(s) added or updated ({index.Count:N0} in all)");
            }
            IndexError = null;
        }
        catch (Exception e) when (e is Microsoft.Data.Sqlite.SqliteException or IOException)
        {
            IndexError = e.Message;
            log("search index: " + e.Message);
        }
    }

    public T WithIndex<T>(Func<SearchIndex?, T> f)
    {
        if (!_ready) return f(null);
        using var index = new SearchIndex(IndexPath);
        return f(index);
    }

    public void Dispose() { }
}

/// <summary>
/// `paperwasp serve` (brief §10, milestone 10): the archive in a browser, on this computer only. Kestrel listens on
/// 127.0.0.1; requests naming any other host are refused (so a web page can't reach it by DNS rebinding); every page
/// is read-only (GET only, the archive opened read-only); archived HTML is sanitised and nothing is loaded from other
/// sites (Content-Security-Policy). Never contacts the forum.
/// </summary>
public static class ReaderApp
{
    public const int DefaultPort = 8642;

    public static WebApplication Build(AppConfig cfg, ReaderState state, int port, Action<WebApplicationBuilder>? tweak = null)
    {
        var builder = WebApplication.CreateSlimBuilder(new WebApplicationOptions { ApplicationName = "Paperwasp.App", Args = [] });
        builder.Logging.ClearProviders();
        builder.WebHost.UseKestrel(o => o.Listen(IPAddress.Loopback, port));
        tweak?.Invoke(builder);
        var app = builder.Build();

        app.Use(async (ctx, next) =>
        {
            var host = ctx.Request.Host.Host;
            if (host is not ("127.0.0.1" or "localhost"))
            {
                ctx.Response.StatusCode = 421;
                await ctx.Response.WriteAsync("This reader only answers to 127.0.0.1.");
                return;
            }
            if (!HttpMethods.IsGet(ctx.Request.Method) && !HttpMethods.IsHead(ctx.Request.Method))
            {
                ctx.Response.StatusCode = 405;
                return;
            }
            var h = ctx.Response.Headers;
            h["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'none'; " +
                                           "object-src 'none'; frame-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";
            h["X-Content-Type-Options"] = "nosniff";
            h["Referrer-Policy"] = "no-referrer";
            h["Cache-Control"] = "no-store";
            await next();
        });

        int Page(HttpContext ctx, string name = "page") =>
            int.TryParse(ctx.Request.Query[name], NumberStyles.None, CultureInfo.InvariantCulture, out var p) && p > 0 ? p : 1;
        long? Num(HttpContext ctx, string name) =>
            long.TryParse(ctx.Request.Query[name], NumberStyles.None, CultureInfo.InvariantCulture, out var v) && v > 0 ? v : null;

        IResult Show(HttpContext ctx, Func<Pages, PageResult> f)
        {
            if (!File.Exists(state.ArchivePath)) return Results.Content(Layout("No archive", "<h1>No archive yet</h1>", null), "text/html; charset=utf-8");
            PageResult page;
            using (var c = Db.OpenReadOnly(state.ArchivePath))
            {
                if (c.UserVersion() < Archive.ContentVersion) return Results.Content(Layout("No archive", "<h1>No content yet</h1>", null), "text/html; charset=utf-8");
                page = f(new Pages(c, state.Renderer));
                if (page.Redirect is not null) return Results.Redirect(page.Redirect);
                var footer = Footer(c);
                var html = Layout(page.Title, page.Body, footer, ctx.Request.Query["q"]);
                return Results.Content(html, "text/html; charset=utf-8", Encoding.UTF8, page.NotFound ? 404 : 200);
            }
        }

        app.MapGet("/", ctx => Show(ctx, p => p.Home()).ExecuteAsync(ctx));
        app.MapGet("/board/{id:long}", (HttpContext ctx, long id) => Show(ctx, p => p.Board(id, Page(ctx))));
        app.MapGet("/topic/{id:long}", (HttpContext ctx, long id) =>
            Show(ctx, p => p.Topic(id, Num(ctx, "start") is { } s ? (int)(s / Pages.PostsPerPage) + 1 : Page(ctx))));
        app.MapGet("/post/{id:long}", (HttpContext ctx, long id) => Show(ctx, p => p.Post(id)));
        app.MapGet("/post/{id:long}/history", (HttpContext ctx, long id) => Show(ctx, p => p.History(id)));
        app.MapGet("/member/{id:long}", (HttpContext ctx, long id) => Show(ctx, p => p.Member(id, Page(ctx))));
        app.MapGet("/members", (HttpContext ctx) => Show(ctx, p => p.Members(ctx.Request.Query["q"], Page(ctx))));
        app.MapGet("/missing", (HttpContext ctx) => Show(ctx, p => p.Missing(Page(ctx))));
        app.MapGet("/search", (HttpContext ctx) =>
        {
            var q = ctx.Request.Query;
            var query = new SearchQuery
            {
                Text = q["q"].ToString(), Mode = q["mode"] == "contains" ? "contains" : "words", Board = Num(ctx, "board"),
                Author = q["author"], From = q["from"], To = q["to"], Order = q["order"].ToString() is "newest" or "oldest" ? q["order"].ToString() : "relevance",
                Page = Page(ctx),
            };
            return Show(ctx, p => state.WithIndex(idx => p.Search(idx, query, Num(ctx, "topic"))));
        });
        app.MapGet("/app.css", () => Results.Text(Css, "text/css; charset=utf-8"));
        app.MapGet("/favicon.ico", () => Results.Bytes(Favicon.Value, "image/x-icon"));
        return app;
    }

    private static readonly Lazy<byte[]> Favicon = new(() =>
    {
        using var s = typeof(ReaderApp).Assembly.GetManifestResourceStream("paperwasp.ico")
            ?? throw new InvalidOperationException("embedded favicon resource 'paperwasp.ico' is missing");
        using var ms = new MemoryStream();
        s.CopyTo(ms);
        return ms.ToArray();
    });

    private static string Footer(Microsoft.Data.Sqlite.SqliteConnection c)
    {
        var topics = c.Long("SELECT count(*) FROM topics");
        var posts = c.Long("SELECT count(*) FROM posts");
        var members = c.Long("SELECT count(*) FROM members");
        var newest = c.Scalar("SELECT max(last_seen_at) FROM posts") as string;
        return $"Archive: {H.N(topics)} topics, {H.N(posts)} posts, {H.N(members)} members; last fetched {H.When(newest)}. " +
               "Read-only, on this computer only; nothing here contacts the forum or any other site.";
    }

    private const string BeeSvg =
        "<svg viewBox=\"0 0 36 24\" width=\"28\" height=\"19\" focusable=\"false\">" +
        "<g class=\"wing w1\"><ellipse cx=\"17\" cy=\"7\" rx=\"6.5\" ry=\"4\" transform=\"rotate(-22 17 7)\"/></g>" +
        "<g class=\"wing w2\"><ellipse cx=\"21\" cy=\"8\" rx=\"5.2\" ry=\"3.2\" transform=\"rotate(16 21 8)\"/></g>" +
        "<polygon points=\"5,14 9,12.5 9,15.5\" fill=\"#231b2e\"/>" +
        "<ellipse cx=\"17\" cy=\"14\" rx=\"8.5\" ry=\"5.2\" fill=\"#ffd230\" stroke=\"#231b2e\" stroke-width=\"1.2\"/>" +
        "<path d=\"M12.5 9.6v8.8M16.5 8.9v10.2M20.5 9.5v9\" stroke=\"#231b2e\" stroke-width=\"2.1\"/>" +
        "<circle cx=\"26.5\" cy=\"13.5\" r=\"3.6\" fill=\"#ffd230\" stroke=\"#231b2e\" stroke-width=\"1.2\"/>" +
        "<circle cx=\"28\" cy=\"12.6\" r=\"1.1\" fill=\"#1a1026\"/>" +
        "<path d=\"M28.5 10.2Q31.5 6.8 33.5 7.5M27.2 10Q29.5 6 31.8 5.8\" fill=\"none\" stroke=\"#231b2e\" stroke-width=\"1\" stroke-linecap=\"round\"/>" +
        "</svg>";

    public static string Layout(string title, string body, string? footer, string? q = null) => $"""
        <!DOCTYPE html>
        <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
        <meta name="referrer" content="no-referrer">
        <title>{H.E(title)} · Paperwasp</title><link rel="icon" href="/favicon.ico"><link rel="stylesheet" href="/app.css"></head>
        <body><div class="pw-bees" aria-hidden="true"><span class="pw-bee pw-bee-1">{BeeSvg}</span></div>
        <header class="top"><a class="brand" href="/">Paperwasp</a>
        <nav><a href="/">Boards</a> <a href="/members">Members</a> <a href="/missing">Missing</a> <a href="/search">Search</a></nav>
        <form action="/search" method="get"><input name="q" value="{H.E(q)}" placeholder="Search the archive" aria-label="Search"></form></header>
        <main>{body}</main>
        <footer>{footer}</footer></body></html>
        """;

    public const string Css = """
        :root { --bg: #f6f5f1; --fg: #1d1d1b; --muted: #6b6a64; --card: #fff; --line: #dedbd2; --accent: #2a5d8f; --warn: #a15c00; --gone: #a4262c; --quote: #f0eee7; }
        @media (prefers-color-scheme: dark) { :root { --bg: #17181a; --fg: #e4e2dc; --muted: #9a978f; --card: #202226; --line: #34373c; --accent: #7fb0e0; --warn: #e0a050; --gone: #f07a7a; --quote: #2a2c31; } }
        * { box-sizing: border-box; }
        body { margin: 0; background: var(--bg); color: var(--fg); font: 15px/1.55 system-ui, "Segoe UI", sans-serif; }
        a { color: var(--accent); text-decoration: none; } a:hover { text-decoration: underline; }
        header.top { display: flex; gap: 1.2rem; align-items: center; padding: .6rem 1.2rem; background: var(--card); border-bottom: 1px solid var(--line); flex-wrap: wrap; }
        header.top .brand { font-weight: 700; font-size: 1.15rem; color: var(--fg); }
        header.top nav a { margin-right: .9rem; }
        header.top form { margin-left: auto; }
        input, select, button { font: inherit; padding: .3rem .5rem; border: 1px solid var(--line); border-radius: 4px; background: var(--card); color: var(--fg); }
        button { cursor: pointer; }
        main { max-width: 1100px; margin: 0 auto; padding: 1rem 1.2rem 2rem; }
        footer { max-width: 1100px; margin: 0 auto; padding: 1rem 1.2rem 2rem; color: var(--muted); font-size: .85rem; border-top: 1px solid var(--line); }
        h1 { font-size: 1.5rem; margin: .4rem 0 .6rem; } h2 { font-size: 1.15rem; margin: 1.4rem 0 .5rem; }
        .muted { color: var(--muted); } .crumbs { color: var(--muted); font-size: .9rem; }
        table.list { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line); }
        table.list th, table.list td { padding: .45rem .6rem; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
        table.list th { font-size: .85rem; color: var(--muted); font-weight: 600; }
        .num { text-align: right !important; white-space: nowrap; }
        .title { font-weight: 600; } .desc { color: var(--muted); font-size: .9rem; } .children { font-size: .9rem; }
        .badge { display: inline-block; font-size: .75rem; padding: 0 .4rem; border: 1px solid var(--line); border-radius: 3px; color: var(--muted); }
        .badge.warn { color: var(--warn); border-color: var(--warn); } .badge.gone { color: var(--gone); border-color: var(--gone); }
        .pager { margin: .7rem 0; } .pager strong, .pager a { margin: 0 .15rem; }
        article.post { display: grid; grid-template-columns: 170px 1fr; gap: 1rem; background: var(--card); border: 1px solid var(--line); border-radius: 6px; padding: .8rem; margin: .7rem 0; }
        article.post.missing { border-left: 4px solid var(--gone); }
        article.post.version { grid-template-columns: 1fr; }
        .poster .name { font-weight: 600; overflow-wrap: anywhere; }
        .postbody header { border-bottom: 1px solid var(--line); padding-bottom: .3rem; margin-bottom: .5rem; }
        .postbody .subject { font-weight: 600; }
        .inner { overflow-wrap: anywhere; }
        .inner blockquote { margin: .5rem 0; padding: .4rem .7rem; background: var(--quote); border-left: 3px solid var(--line); }
        .inner cite { display: block; font-size: .85rem; color: var(--muted); font-style: normal; }
        .inner pre, .inner code { white-space: pre-wrap; font-family: Consolas, monospace; font-size: .9rem; }
        .inner .ext-media { font-size: .9rem; }
        .attachments, .edited { font-size: .85rem; color: var(--muted); margin-top: .6rem; }
        .signature { font-size: .85rem; color: var(--muted); border-top: 1px dashed var(--line); margin-top: .7rem; padding-top: .4rem; }
        article.hit { background: var(--card); border: 1px solid var(--line); border-radius: 6px; padding: .6rem .8rem; margin: .6rem 0; }
        article.hit p { margin: .3rem 0 0; } mark { background: #f3d36b; color: #111; padding: 0 1px; }
        form.search { display: flex; flex-wrap: wrap; gap: .4rem; margin-bottom: 1rem; } form.search input[name=q] { flex: 1 1 280px; }
        form.inline { margin: .5rem 0; }
        dl.facts { display: grid; grid-template-columns: max-content 1fr; gap: .2rem 1rem; } dl.facts dt { color: var(--muted); }
        .pw-bees { position: fixed; inset: 0; pointer-events: none; overflow: hidden; z-index: 40; }
        .pw-bee { position: absolute; left: 0; top: 0; opacity: .88; filter: drop-shadow(0 2px 4px rgba(0,0,0,.22)); will-change: transform; }
        .pw-bee .wing ellipse { fill: rgba(160, 235, 255, .68); stroke: rgba(210, 140, 255, .85); stroke-width: .9; }
        .pw-bee .w1 { transform-origin: 17px 12px; animation: pw-flap .16s ease-in-out infinite alternate; }
        .pw-bee .w2 { transform-origin: 20px 12px; animation: pw-flap .16s ease-in-out -.08s infinite alternate; }
        .pw-bee-1 { animation: pw-flight-1 22s linear infinite; }
        @keyframes pw-flap { from { transform: scaleY(1) rotate(-8deg); } to { transform: scaleY(.35) rotate(14deg); } }
        @keyframes pw-flight-1 {
            0%   { transform: translate(-4vw, 14px) scaleX(1) rotate(-4deg); }
            18%  { transform: translate(26vw, 42px) scaleX(1) rotate(5deg); }
            36%  { transform: translate(62vw, 10px) scaleX(1) rotate(-6deg); }
            49%  { transform: translate(102vw, 34px) scaleX(1) rotate(3deg); }
            50%  { transform: translate(102vw, 56px) scaleX(-1) rotate(-4deg); }
            68%  { transform: translate(64vw, 22px) scaleX(-1) rotate(6deg); }
            85%  { transform: translate(24vw, 52px) scaleX(-1) rotate(-5deg); }
            99%  { transform: translate(-4vw, 26px) scaleX(-1) rotate(2deg); }
            100% { transform: translate(-4vw, 14px) scaleX(1) rotate(-4deg); }
        }
        @media (prefers-reduced-motion: reduce) { .pw-bees { display: none; } }
        @media (max-width: 700px) { article.post { grid-template-columns: 1fr; } }
        """;
}
