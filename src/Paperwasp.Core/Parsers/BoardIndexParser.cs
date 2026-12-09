using System.Text.RegularExpressions;
using AngleSharp.Dom;
using static Paperwasp.Parsers.Html;

namespace Paperwasp.Parsers;

/// <param name="Posts">For a redirect child: its click count.</param>
public sealed record ChildLink(long BoardId, string Name, long? Topics, long? Posts, bool IsRedirect);

/// <param name="Posts">Null for a redirect board. Parents include their children (countChildPosts).</param>
/// <param name="LastPostText">The whole "Last post: ..." line, never parsed as a last msg (it points to the first unread).</param>
/// <param name="LastPostTime">The time part of that line, as shown.</param>
public sealed record BoardEntry(long BoardId, string Name, string DescriptionHtml, bool IsRedirect, long? Posts, long? Topics,
    long? RedirectClicks, IReadOnlyList<Person> Moderators, string LastPostText, string LastPostTime,
    IReadOnlyList<ChildLink> Children, int Order);

public sealed record Category(long CategoryId, string Name, int Order, IReadOnlyList<BoardEntry> Boards);

public sealed record BoardIndex(IReadOnlyList<Category> Categories)
{
    public IEnumerable<BoardEntry> AllBoards => Categories.SelectMany(c => c.Boards);
}

/// <summary>
/// The board index (Themes/default/BoardIndex.template.php, Sources/Subs-BoardIndex.php) and the child-board
/// blocks on board pages, which use the same per-board markup.
/// </summary>
public static class BoardIndexParser
{
    public const string Version = "boardindex-cs1";

    private static readonly Regex BoardDiv = new(@"^board_(\d+)$", RegexOptions.Compiled);
    private static readonly Regex CategoryId = new(@"^category_(\d+)$", RegexOptions.Compiled);
    private static readonly Regex ChildTitle = new(@"\(Topics: ([\d,.  ]+), Posts: ([\d,.  ]+)\)", RegexOptions.Compiled);
    private static readonly Regex RedirectChildTitle = new(@"^([\d,.  ]+) Redirects\b", RegexOptions.Compiled);
    private static readonly Regex Stats = new(@"Posts:\s*([\d,.  ]+?)\s*Topics:\s*([\d,.  ]+)", RegexOptions.Compiled);
    private static readonly Regex Redirects = new(@"Redirects:\s*([\d,.  ]+)", RegexOptions.Compiled);

    public static BoardIndex Parse(string text)
    {
        var doc = Html.Parse(text);
        var table = One(doc, "div#boardindex_table", "#boardindex_table");
        var cats = new List<Category>();
        var seen = new HashSet<long>();
        var order = 0;
        foreach (var bar in table.QuerySelectorAll("div.cat_bar[id^='category_']"))
        {
            var m = CategoryId.Match(Attr(bar, "id"));
            if (!m.Success) throw new UnexpectedStructure($"odd category id '{Attr(bar, "id")}'");
            var cid = Long(m.Groups[1].Value);
            var name = TextOf(One(bar, "h3", $"category {cid} title"));
            var boardsDiv = One(table, $"div#category_{cid}_boards", $"category {cid} boards");
            var boards = Entries(boardsDiv);
            foreach (var b in boards)
                if (!seen.Add(b.BoardId)) throw new UnexpectedStructure($"board {b.BoardId} listed twice");
            cats.Add(new Category(cid, name, order++, boards));
        }
        if (cats.Count == 0) throw new UnexpectedStructure("board index lists no categories");
        return new BoardIndex(cats);
    }

    /// <summary>Every div#board_N directly inside the container.</summary>
    public static List<BoardEntry> Entries(IElement container)
    {
        var list = new List<BoardEntry>();
        var order = 0;
        foreach (var div in container.Children.Where(c => c.LocalName == "div" && BoardDiv.IsMatch(c.Id ?? "")))
        {
            var id = Long(BoardDiv.Match(div.Id!).Groups[1].Value);
            var subject = One(div, "a.subject", $"board {id} name link");
            if (Attr(subject, "id") != $"b{id}" || Links.Board(subject.GetAttribute("href")) != (id, 0))
                throw new UnexpectedStructure($"board {id}: name link doesn't point to board {id}");
            var isRedirect = Kids(div, "div", "board_icon").Any(i => i.QuerySelector("a.board_redirect") is not null);
            var stats = TextOf(OneKid(div, "div", "board_stats", $"board {id} stats"));
            long? posts = null, topics = null, clicks = null;
            if (isRedirect)
            {
                var r = Redirects.Match(stats);
                if (!r.Success) throw new UnexpectedStructure($"redirect board {id}: no 'Redirects:' count in '{stats}'");
                clicks = ParseCount(r.Groups[1].Value, "redirects");
            }
            else
            {
                var s = Stats.Match(stats);
                if (!s.Success) throw new UnexpectedStructure($"board {id}: stats '{stats}' aren't 'Posts: N Topics: N'");
                posts = ParseCount(s.Groups[1].Value, "posts");
                topics = ParseCount(s.Groups[2].Value, "topics");
            }
            var mods = div.QuerySelectorAll("p.moderators a")
                .Select(a => new Person(Links.Profile(a.GetAttribute("href")), TextOf(a))).ToList();
            var children = new List<ChildLink>();
            if (div.Children.FirstOrDefault(c => c.LocalName == "div" && c.Id == $"board_{id}_children") is { } kids)
            {
                foreach (var a in kids.QuerySelectorAll("a[href]"))
                {
                    if (Links.Board(a.GetAttribute("href")) is not { } link) continue; // the "New" marker links to action=unread
                    var title = Attr(a, "title");
                    var cm = ChildTitle.Match(title);
                    var rm = RedirectChildTitle.Match(title);
                    if (cm.Success)
                        children.Add(new ChildLink(link.Id, TextOf(a), ParseCount(cm.Groups[1].Value, "topics"), ParseCount(cm.Groups[2].Value, "posts"), false));
                    else if (rm.Success)
                        children.Add(new ChildLink(link.Id, TextOf(a), null, ParseCount(rm.Groups[1].Value, "redirects"), true));
                    else
                        throw new UnexpectedStructure($"board {id}: child board link title '{title}' not understood");
                }
            }
            var last = Kid(div, "div", "lastpost");
            var (lastText, lastTime) = LastPost(last);
            list.Add(new BoardEntry(id, TextOf(subject), InnerHtml(div.QuerySelector("div.board_description")), isRedirect,
                posts, topics, clicks, mods, lastText, lastTime, children, order++));
        }
        return list;
    }

    /// <summary>"Last post: TIME &lt;span class=postby&gt;SUBJECT by NAME&lt;/span&gt;" → (whole line, TIME).</summary>
    private static (string Text, string Time) LastPost(IElement? last)
    {
        var text = TextOf(last);
        if (text.Length == 0) return ("", "");
        var time = text;
        if (last!.QuerySelector("span.postby") is { } by)
        {
            var b = TextOf(by);
            if (time.EndsWith(b, StringComparison.Ordinal)) time = time[..^b.Length].Trim();
        }
        const string label = "Last post:";
        if (time.StartsWith(label, StringComparison.Ordinal)) time = time[label.Length..].Trim();
        return (text, time);
    }
}
