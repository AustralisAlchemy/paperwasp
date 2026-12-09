using System.Text.RegularExpressions;
using AngleSharp.Dom;
using static Paperwasp.Parsers.Html;

namespace Paperwasp.Parsers;

/// <param name="LastMsgId">From the last-post link topic,T.msgM#new (the real last msg); the first msg with no replies.</param>
/// <param name="IsApproved">False for the account's own topic "(awaiting approval)".</param>
/// <param name="HasNew">The "New" marker (it links to the first unread msg, not the last).</param>
/// <param name="Position">0-based position on this page.</param>
public sealed record TopicEntry(long TopicId, long FirstMsgId, long LastMsgId, string Subject, Person? Starter, long Replies,
    long Views, string LastPostTimeText, Person? LastPoster, bool IsSticky, bool IsLocked, bool IsMoved, bool HasPoll,
    bool IsApproved, bool HasNew, int Position);

public sealed record BoardPage(long BoardId, string Name, string DescriptionHtml, IReadOnlyList<BoardEntry> ChildBoards,
    IReadOnlyList<TopicEntry> Topics, Pagination Pagination);

/// <summary>Board listing pages board,N.START (Themes/default/MessageIndex.template.php).</summary>
public static class BoardPageParser
{
    public const string Version = "boardpage-cs1";

    private static readonly Regex MsgSpan = new(@"^msg_(\d+)$", RegexOptions.Compiled);
    private static readonly Regex RepliesViews = new(@"Replies:\s*([\d,.  ]+)\s*Views:\s*([\d,.  ]+)", RegexOptions.Compiled);

    public static BoardPage Parse(string text, long expectedBoard)
    {
        var doc = Html.Parse(text);
        var head = One(doc, "div#display_head", "#display_head");
        var name = TextOf(One(head, "h2.display_title", "board title"));
        var pag = Paging.Read(doc);
        foreach (var a in Paging.NavLinks(doc))
            if (Links.Board(a.GetAttribute("href")) is not { } bl || bl.Id != expectedBoard)
                throw new UnexpectedStructure($"page link '{Attr(a, "href")}' isn't for board {expectedBoard}");
        var children = MaybeOne(doc, $"div#board_{expectedBoard}_childboards", "child boards block") is { } cb
            ? BoardIndexParser.Entries(cb) : [];
        var container = One(doc, "div#messageindex", "#messageindex");
        var rows = Kids(container, "div").Where(d => d.Id == "topic_container")
            .SelectMany(tc => Kids(tc, "div", "windowbg")).ToList();
        var topics = rows.Select((d, i) => Row(d, i)).ToList();
        var dup = topics.GroupBy(t => t.TopicId).FirstOrDefault(g => g.Count() > 1);
        if (dup is not null) throw new UnexpectedStructure($"topic {dup.Key} is listed twice on one board page");
        var desc = Kid(head, "p") is { } p && !TextOf(p).StartsWith("Moderator", StringComparison.Ordinal)
                   && !TextOf(p).StartsWith("Members", StringComparison.Ordinal) && !TextOf(p).StartsWith("0 Members", StringComparison.Ordinal)
            ? InnerHtml(p) : "";
        return new BoardPage(expectedBoard, name, desc, children, topics, pag);
    }

    private static bool Icon(IElement row, string name) =>
        row.QuerySelectorAll("div.icons span.main_icons").Any(s => s.ClassList.Contains(name));

    public static TopicEntry Row(IElement div, int position)
    {
        var span = One(div, "span[id^='msg_']", "first-post span");
        var m = MsgSpan.Match(Attr(span, "id"));
        if (!m.Success) throw new UnexpectedStructure($"odd first-post span id '{Attr(span, "id")}'");
        var firstMsg = Long(m.Groups[1].Value);
        var a = Kids(span, "a").ToList() is [var only] ? only : throw new UnexpectedStructure("expected exactly one subject link");
        var link = Links.Topic(a.GetAttribute("href"));
        if (link is not { Start: 0 }) throw new UnexpectedStructure($"subject link isn't topic,T.0: '{Attr(a, "href")}'");
        var tid = link.TopicId;

        Person? starter = null;
        if (MaybeOne(div, "div.info p.floatleft", "starter") is { } sp)
        {
            var t = TextOf(sp);
            if (!t.StartsWith("Started by", StringComparison.Ordinal)) throw new UnexpectedStructure($"topic {tid}: starter line '{t}'");
            starter = Links.PersonIn(sp);
            if (starter is { MemberId: null }) starter = new Person(null, starter.Name["Started by".Length..].Trim());
        }

        var stats = TextOf(OneKid(div, "div", "board_stats", $"topic {tid} stats"));
        var rv = RepliesViews.Match(stats);
        if (!rv.Success) throw new UnexpectedStructure($"topic {tid}: stats '{stats}' aren't 'Replies: N Views: N'");
        var replies = ParseCount(rv.Groups[1].Value, "replies");
        var views = ParseCount(rv.Groups[2].Value, "views");

        var lastDiv = OneKid(div, "div", "lastpost", $"topic {tid} last post");
        var first = lastDiv.QuerySelector("a[href]");
        var lastLink = Links.Topic(first?.GetAttribute("href"));
        if (lastLink is null || lastLink.TopicId != tid) throw new UnexpectedStructure($"topic {tid}: last-post link missing or for another topic");
        long lastMsg;
        if (lastLink.Msg is { } lm) lastMsg = lm;
        else if (lastLink.Start == 0 && replies == 0) lastMsg = firstMsg;
        else throw new UnexpectedStructure($"topic {tid}: last-post link '{Attr(first!, "href")}' has no msg ID");

        // "<a href=topic,T.msgM#new>TIME</a><br>by <a href=profile>Name</a>", or "by Name" for a guest
        var lastPoster = Links.PersonIn(lastDiv);
        var when = TextOf(first);
        if (lastPoster is not { MemberId: not null })
        {
            var full = TextOf(lastDiv);
            var rest = full.StartsWith(when, StringComparison.Ordinal) ? full[when.Length..].Trim() : "";
            lastPoster = rest.StartsWith("by", StringComparison.Ordinal) && rest[2..].Trim().Length > 0 ? new Person(null, rest[2..].Trim()) : null;
        }
        var awaiting = TextOf(span).Contains("(awaiting approval)", StringComparison.Ordinal);
        return new TopicEntry(tid, firstMsg, lastMsg, TextOf(a), starter, replies, views, when, lastPoster,
            Icon(div, "sticky") || div.ClassList.Contains("sticky"), Icon(div, "lock") || div.ClassList.Contains("locked"),
            Icon(div, "move"), Icon(div, "poll"), !awaiting, div.QuerySelector("a.new_posts") is not null, position);
    }
}
