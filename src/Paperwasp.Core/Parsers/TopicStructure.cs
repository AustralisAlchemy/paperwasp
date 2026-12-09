using System.Text;
using System.Text.RegularExpressions;
using AngleSharp.Dom;
using static Paperwasp.Parsers.Html;

namespace Paperwasp.Parsers;

/// <param name="Counter">The post's position in the topic as served (0 = first post).</param>
/// <param name="Approved">False for the account's own unapproved post (approvebg).</param>
public sealed record PostSlot(long MsgId, long Counter, bool Approved);

/// <param name="Start">The offset the server actually served (from the quick-moderation form).</param>
public sealed record TopicPage(long TopicId, long Start, string Subject, IReadOnlyList<PostSlot> Posts, Pagination Pagination);

/// <summary>
/// The topic-page structure check the crawl relies on (Themes/default/Display.template.php): "is this the page we
/// asked for, and which posts are on it?". The full post parser (milestone 5) reads the same stored pages.
/// Post bodies and signatures are cut out of the served text by counting div tags before parsing (Py-D43): imported
/// Hive posts hold stray markup that would otherwise nest one post inside another or end the document early.
/// </summary>
public static class TopicStructure
{
    public const string Version = "topic-cs1";

    private static readonly Regex QuickMod = new(@"[?;&]action=quickmod2;topic=(\d+)\.(\d+)", RegexOptions.Compiled);
    private static readonly Regex MsgDiv = new(@"^msg(\d+)$", RegexOptions.Compiled);
    private static readonly Regex UserDiv = new(@"<div class=""inner"" data-msgid=""(\d+)"" id=""msg_\1"">|<div class=""signature"" id=""msg_(\d+)_signature"">", RegexOptions.Compiled);
    private static readonly Regex DivTag = new(@"<div\b|</div\s*>", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Counter = new(@"^#(\d+)$", RegexOptions.Compiled);

    /// <summary>Start of the &lt;/div&gt; closing the div whose opening tag ends at pos, counting tags in the served text.</summary>
    public static int MatchingClose(string text, int pos)
    {
        var depth = 1;
        for (var m = DivTag.Match(text, pos); m.Success; m = m.NextMatch())
        {
            depth += m.Value.StartsWith("</", StringComparison.Ordinal) ? -1 : 1;
            if (depth == 0) return m.Index;
        }
        throw new UnexpectedStructure("a post body or signature has no closing </div>");
    }

    /// <summary>(start of div.inner#msg_{id}'s opening tag, start of the body, start of its closing &lt;/div&gt;).</summary>
    public static (int Tag, int Body, int Close) BodySpan(string text, long msgId)
    {
        var tag = $"<div class=\"inner\" data-msgid=\"{msgId}\" id=\"msg_{msgId}\">";
        var i = text.IndexOf(tag, StringComparison.Ordinal);
        if (i < 0) throw new UnexpectedStructure($"msg {msgId}: body tag not in the expected form");
        var body = i + tag.Length;
        return (i, body, MatchingClose(text, body));
    }

    /// <summary>The page with every post body and signature emptied (tags kept), so only the template is parsed.</summary>
    public static string WithoutUserContent(string text)
    {
        var sb = new StringBuilder(text.Length);
        var pos = 0;
        foreach (Match m in UserDiv.Matches(text))
        {
            if (m.Index < pos) continue; // inside content already cut
            var close = MatchingClose(text, m.Index + m.Length);
            sb.Append(text, pos, m.Index + m.Length - pos);
            pos = close;
        }
        sb.Append(text, pos, text.Length - pos);
        return sb.ToString();
    }

    public static TopicPage Parse(string text, long expectedTopic) => Parse(Html.Parse(WithoutUserContent(text)), expectedTopic);

    /// <summary>From the page already parsed with user content cut out (<see cref="WithoutUserContent"/>).</summary>
    public static TopicPage Parse(IDocument doc, long expectedTopic)
    {
        var subject = TextOf(One(doc, "span#top_subject", "#top_subject"));
        var postsDiv = One(doc, "div#forumposts", "#forumposts");
        var form = One(postsDiv, "form#quickModForm", "#quickModForm");
        var qm = QuickMod.Match(Attr(form, "action"));
        if (!qm.Success) throw new UnexpectedStructure($"quick-moderation form action '{Attr(form, "action")}' has no topic=T.START");
        var tid = Long(qm.Groups[1].Value);
        var start = Long(qm.Groups[2].Value);
        if (tid != expectedTopic) throw new UnexpectedStructure($"page is for topic {tid}, not {expectedTopic}");
        var pag = Paging.Read(doc);
        foreach (var a in Paging.NavLinks(doc))
            if (Links.Topic(a.GetAttribute("href")) is not { } tl || tl.TopicId != tid)
                throw new UnexpectedStructure($"page link '{Attr(a, "href")}' isn't for topic {tid}");

        var slots = new List<PostSlot>();
        foreach (var div in postsDiv.QuerySelectorAll("div[id^='msg']"))
        {
            var mm = MsgDiv.Match(div.Id ?? "");
            if (!mm.Success) continue; // msg_{id} (the body) and msg_{id}_signature sit inside the post
            var msg = Long(mm.Groups[1].Value);
            One(div, $"div.inner[id='msg_{msg}'][data-msgid='{msg}']", $"body of msg {msg}");
            // only this post's own number: stray markup could nest the next post inside this one (topic 8017)
            var num = div.QuerySelectorAll("span.page_number").FirstOrDefault(s => NearestPost(s) == div);
            long counter = 0;
            if (num is not null)
            {
                var t = TextOf(num);
                var cm = Counter.Match(t);
                if (!cm.Success) throw new UnexpectedStructure($"msg {msg}: post number '{t}'");
                counter = Long(cm.Groups[1].Value);
            }
            slots.Add(new PostSlot(msg, counter, !div.ClassList.Contains("approvebg")));
        }
        if (slots.Count == 0) throw new UnexpectedStructure("topic page has no posts");
        if (slots.GroupBy(s => s.MsgId).FirstOrDefault(g => g.Count() > 1) is { } dup)
            throw new UnexpectedStructure($"msg {dup.Key} appears twice on one page");
        for (var i = 0; i < slots.Count; i++)
            if (slots[i].Counter != start + i)
                throw new UnexpectedStructure($"post numbers [{string.Join(", ", slots.Select(s => s.Counter))}] aren't {start}..{start + slots.Count - 1}");
        if (pag.CurrentStart is { } cs && cs != start)
            throw new UnexpectedStructure($"page index says offset {cs}, the form says {start}");
        if (pag.PerPage is null && pag.CurrentPage > 1)
        {
            // page 2 of 2: the links can't show the per-page value; the served offset can
            var n = pag.CurrentPage - 1;
            if (start % n != 0 || start / n <= 0) throw new UnexpectedStructure($"offset {start} doesn't fit page {pag.CurrentPage}");
            pag = pag with { PerPage = (int)(start / n), CurrentStart = start };
        }
        return new TopicPage(tid, start, subject, slots, pag);
    }

    /// <summary>The nearest enclosing post container (div#msg{id}).</summary>
    public static IElement? NearestPost(IElement e)
    {
        for (var p = e.ParentElement; p is not null; p = p.ParentElement)
            if (MsgDiv.IsMatch(p.Id ?? "")) return p;
        return null;
    }
}
