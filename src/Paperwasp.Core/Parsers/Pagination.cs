using System.Text.RegularExpressions;
using AngleSharp.Dom;
using static Paperwasp.Parsers.Html;

namespace Paperwasp.Parsers;

/// <summary>SMF's page index as served.</summary>
/// <param name="CurrentPage">1-based, as served.</param>
/// <param name="PerPage">From the links; null when only one page (or when the links can't show it).</param>
/// <param name="CurrentStart">The served offset, when the per-page value is known (0 on page 1).</param>
/// <param name="HasAllLink">An "All" link (enableAllMessages); noted, never a page, never requested.</param>
public sealed record Pagination(int CurrentPage, int LastPage, int? PerPage, long? CurrentStart, bool HasAllLink);

/// <summary>Reads <c>constructPageIndex</c> output (Sources/Subs.php, compact mode) from the first div.pagelinks.</summary>
public static class Paging
{
    private static readonly Regex StartInHref = new(@"(?:/(?:board|topic),\d+\.(\d+)\.html|[?;&](?:board|topic)=\d+\.(\d+)|[;&]start=(\d+))", RegexOptions.Compiled);
    private static readonly Regex AllLink = new(@"(?:/all\.html|[;&]all)(?:$|[#;&])", RegexOptions.Compiled);

    /// <summary>The nav_page links of every page index under root (for "every link is for this board/topic" checks).</summary>
    public static IEnumerable<IElement> NavLinks(IParentNode root) => root.QuerySelectorAll("div.pagelinks a.nav_page");

    public static Pagination Read(IParentNode root)
    {
        var block = root.QuerySelector("div.pagelinks") ?? throw new UnexpectedStructure("no page index (.pagelinks)");
        var cur = block.QuerySelectorAll("span.current_page");
        var pages = new Dictionary<int, long>();
        var arrows = new Dictionary<string, long>();
        var hasAll = false;
        foreach (var a in block.QuerySelectorAll("a.nav_page"))
        {
            var href = Attr(a, "href");
            if (AllLink.IsMatch(href)) { hasAll = true; continue; }
            var m = StartInHref.Match(href);
            if (!m.Success) throw new UnexpectedStructure($"page link without an offset: '{href}'");
            var offset = Long(m.Groups.Values.Skip(1).First(g => g.Success).Value);
            var label = TextOf(a);
            if (IsDigits(label)) pages[Int(label)] = offset;
            else if (a.QuerySelector("span.next_page") is not null) arrows["next"] = offset;
            else if (a.QuerySelector("span.previous_page") is not null) arrows["prev"] = offset;
            else throw new UnexpectedStructure($"unrecognised page link '{href}'");
        }
        if (cur.Length == 0 && pages.Count == 0) return new Pagination(1, 1, null, 0, hasAll); // an empty board
        if (cur.Length != 1 || !IsDigits(TextOf(cur[0]))) throw new UnexpectedStructure("page index has no single current page");
        var current = Int(TextOf(cur[0]));
        var known = new Dictionary<int, long>(pages);
        foreach (var (pageNo, key) in new[] { (current + 1, "next"), (current - 1, "prev") })
        {
            if (!arrows.TryGetValue(key, out var off)) continue;
            if (pages.TryGetValue(pageNo, out var p) && p != off)
                throw new UnexpectedStructure($"the {key}-page arrow and page {pageNo}'s link disagree");
            known[pageNo] = off;
        }
        int? perPage = null;
        foreach (var (n, start) in known)
        {
            if (n == 1)
            {
                if (start != 0) throw new UnexpectedStructure("page 1 doesn't start at 0");
                continue;
            }
            if (n < 1 || start % (n - 1) != 0 || start / (n - 1) <= 0 || (perPage is { } pp && start / (n - 1) != pp))
                throw new UnexpectedStructure($"page links disagree about the number per page ({string.Join(", ", pages.Select(kv => $"{kv.Key}:{kv.Value}"))})");
            perPage = (int)(start / (n - 1));
        }
        var last = pages.Keys.Append(current).Max();
        long? curStart = perPage is { } q ? (long)(current - 1) * q : current == 1 ? 0 : null;
        return new Pagination(current, last, perPage, curStart, hasAll);
    }
}
