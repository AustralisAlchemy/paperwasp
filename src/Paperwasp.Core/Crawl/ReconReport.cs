using System.Globalization;
using Paperwasp.Checks;
using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Crawl;

/// <summary>Board counts from the board index, with children subtracted from their parents (countChildPosts on).</summary>
public sealed record BoardCount(long BoardId, string Name, long? ParentId, long CategoryId, bool IsRedirect, long Topics, long Posts,
    long IndexTopics, long IndexPosts, long? Clicks);

/// <summary>
/// What a recon run's stored pages say (brief §12 milestone 4): boards and counts, per-page settings, the time
/// format, the feed, the pasted pages, and the request estimate for the listings. Built only from stored pages.
/// </summary>
public static class ReconReport
{
    private static string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>Per-board counts: a parent's own counts are the index counts minus its non-redirect children's.</summary>
    public static List<BoardCount> Counts(BoardIndex index)
    {
        var list = new List<BoardCount>();
        foreach (var cat in index.Categories)
            foreach (var b in cat.Boards)
            {
                var kids = b.Children.Where(c => !c.IsRedirect).ToList();
                var t = (b.Topics ?? 0) - kids.Sum(c => c.Topics ?? 0);
                var p = (b.Posts ?? 0) - kids.Sum(c => c.Posts ?? 0);
                list.Add(new BoardCount(b.BoardId, b.Name, null, cat.CategoryId, b.IsRedirect, b.IsRedirect ? 0 : t, b.IsRedirect ? 0 : p,
                    b.Topics ?? 0, b.Posts ?? 0, b.RedirectClicks));
                foreach (var c in b.Children)
                    list.Add(new BoardCount(c.BoardId, c.Name, b.BoardId, cat.CategoryId, c.IsRedirect, c.IsRedirect ? 0 : c.Topics ?? 0,
                        c.IsRedirect ? 0 : c.Posts ?? 0, c.Topics ?? 0, c.IsRedirect ? 0 : c.Posts ?? 0, c.IsRedirect ? c.Posts : null));
            }
        return list;
    }

    /// <summary>Listing pages for every non-redirect board (children included): Σ max(1, ⌈topics/per page⌉).</summary>
    public static long ListingPages(IEnumerable<BoardCount> counts, int perPage) =>
        counts.Where(c => !c.IsRedirect).Sum(c => Math.Max(1, (c.Topics + perPage - 1) / perPage));

    public static List<string> Build(AppConfig cfg, IReadOnlyList<StoredResponse> responses, Func<StoredResponse, string> text)
    {
        var o = new List<string>();
        var times = TimeParser.For(cfg);
        var validate = new Validate(cfg);
        var usable = responses.Where(s => s.Status == 200 && s.RClass is "valid" or "unexpected").ToList();
        var versions = usable.Select(s => s.SmfVersion).Where(v => v is not null).Distinct().ToList();
        if (versions.Count > 0) o.Add("SMF version(s) in the footer: " + string.Join(", ", versions));

        if (usable.LastOrDefault(s => s.Kind == "board_index" && s.MemberId == cfg.Forum.MemberId) is { } bi)
            BoardIndexPart(o, cfg, bi, text(bi), times);
        else
            o.Add("No board index served to the crawl account in this run.");

        foreach (var s in usable.Where(s => s.Kind is not ("board_index" or "login_page" or "login_post" or "login_check" or "robots" or "avatar")))
        {
            var req = ParseCheck.RequestOf(s);
            if (req is null) continue;
            var body = text(s);
            var problem = validate.Problem(req, body);
            if (problem is not null)
            {
                o.Add($"Page raw {s.Id} {req}: UNEXPECTED: {problem}");
                continue;
            }
            o.Add($"Page raw {s.Id} {req}: " + Describe(req, body, ServerDate(s), times));
        }
        return o;
    }

    private static DateTimeOffset? ServerDate(StoredResponse s) =>
        DateTimeOffset.TryParse(s.ServerDate, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var d) ? d : null;

    private static void BoardIndexPart(List<string> o, AppConfig cfg, StoredResponse s, string body, TimeParser times)
    {
        BoardIndex index;
        try { index = BoardIndexParser.Parse(body); }
        catch (UnexpectedStructure e)
        {
            o.Add($"Board index raw {s.Id}: UNEXPECTED: {e.Message}");
            return;
        }
        var counts = Counts(index);
        var top = index.AllBoards.ToList();
        var children = counts.Where(c => c.ParentId is not null).ToList();
        o.Add($"Board index raw {s.Id} ({s.FetchedAt}): {index.Categories.Count} categories, {top.Count} top-level boards " +
              $"({top.Count(b => b.IsRedirect)} redirect), {children.Count} child boards");
        foreach (var cat in index.Categories)
        {
            o.Add($"  category {cat.CategoryId}: {cat.Name}");
            foreach (var c in counts.Where(c => c.CategoryId == cat.CategoryId))
            {
                var indent = c.ParentId is null ? "    " : "      ";
                o.Add(c.IsRedirect
                    ? $"{indent}board {c.BoardId,-4} {c.Name}: redirect board, {N(c.Clicks ?? 0)} clicks (never requested)"
                    : $"{indent}board {c.BoardId,-4} {c.Name}: {N(c.Topics)} topics, {N(c.Posts)} posts" +
                      (c.IndexTopics != c.Topics ? $" (index {N(c.IndexTopics)}/{N(c.IndexPosts)} incl. children)" : ""));
            }
        }
        var real = counts.Where(c => !c.IsRedirect).ToList();
        var topics = real.Sum(c => c.Topics);
        var posts = real.Sum(c => c.Posts);
        var pp = cfg.Forum.PostsPerPage;
        o.Add($"  Totals (children subtracted from parents): {N(topics)} topics, {N(posts)} posts");
        o.Add($"  Listing pages at {cfg.Forum.TopicsPerPage} per page: {N(ListingPages(real, cfg.Forum.TopicsPerPage))} (child boards included)");
        o.Add($"  Topic pages at {pp} per page: at least {N(topics)}, at most about {N(topics + (posts + pp - 1) / pp)} (exact after the listings)");
        var mods = top.SelectMany(b => b.Moderators).Select(m => m.Name).Distinct().ToList();
        o.Add("  Moderators named on the index: " + (mods.Count == 0 ? "none" : string.Join(", ", mods)));
        var shown = top.Where(b => b.LastPostTime.Length > 0).ToList();
        var date = ServerDate(s);
        var bad = shown.Where(b => times.Parse(b.LastPostTime, date) is null).ToList();
        o.Add($"  Last-post times: {shown.Count - bad.Count} of {shown.Count} parse with time_format '{cfg.Forum.TimeFormat}' in {cfg.Forum.TimeZone}" +
              (shown.Count(b => times.Parse(b.LastPostTime, date)?.Relative == true) is var rel and > 0 ? $" ({rel} shown as Today/Yesterday)" : ""));
        foreach (var b in bad.Take(3)) o.Add($"    not understood: board {b.BoardId}: '{b.LastPostTime}'");
    }

    private static string Describe(Request req, string body, DateTimeOffset? date, TimeParser times)
    {
        static string PageOf(Pagination p) => $"page {p.CurrentPage} of {p.LastPage}" + (p.PerPage is { } n ? $", {n} per page" : "") +
                                              (p.HasAllLink ? ", 'All' link present (never followed)" : "");
        switch (req.Kind)
        {
            case Kind.Board:
                var b = BoardPageParser.Parse(body, req.Id!.Value);
                return $"board '{b.Name}', {PageOf(b.Pagination)}, {b.Topics.Count} topics ({b.Topics.Count(t => t.IsSticky)} sticky)" +
                       (b.ChildBoards.Count > 0 ? $", child boards {string.Join(", ", b.ChildBoards.Select(c => c.BoardId))}" : "");
            case Kind.Topic or Kind.TopicMsg:
                var t = TopicStructure.Parse(body, req.Id!.Value);
                return $"topic '{t.Subject}', served start {t.Start}, {PageOf(t.Pagination)}, {t.Posts.Count} posts " +
                       $"(msgs {t.Posts[0].MsgId}..{t.Posts[^1].MsgId})" + (req.Msg is { } m ? (t.Posts.Any(p => p.MsgId == m) ? $", msg {m} on it" : $", msg {m} not on it") : "");
            case Kind.MemberList:
                var ml = MembersParser.ParseList(body, req.Start ?? 0);
                return $"member list, {PageOf(ml.Pagination)}, {ml.Rows.Count} members ({ml.Rows[0].Name} .. {ml.Rows[^1].Name})";
            case Kind.Profile:
                var pr = MembersParser.ParseProfile(body, req.Id!.Value);
                return $"profile of '{pr.Name}', {N(pr.PostCount)} posts, registered {pr.Fields.GetValueOrDefault("registered")}" +
                       (pr.Fields.TryGetValue("registered", out var reg) && times.Parse(reg, date) is null ? " (time not understood)" : "");
            case Kind.Feed:
                var f = FeedParser.Parse(body);
                if (f.Count == 0) return "feed with no posts";
                var ts = f.Select(p => p.TimeUtc).Where(x => x is not null).Order(StringComparer.Ordinal).ToList();
                var span = ts.Count > 1 ? (DateTimeOffset.Parse(ts[^1]!, CultureInfo.InvariantCulture) - DateTimeOffset.Parse(ts[0]!, CultureInfo.InvariantCulture)).TotalDays : 0;
                return string.Create(CultureInfo.InvariantCulture,
                    $"{f.Count} posts, msgs {f.Min(p => p.MsgId)}..{f.Max(p => p.MsgId)}, {ts.FirstOrDefault()} to {ts.LastOrDefault()} ({span:0.0} days), {f.Select(p => p.BoardId).Distinct().Count()} boards");
            default:
                return "ok";
        }
    }
}
