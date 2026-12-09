using System.Text;
using System.Text.RegularExpressions;
using AngleSharp.Dom;
using static Paperwasp.Parsers.Html;

namespace Paperwasp.Parsers;

/// <param name="Depth">1 for a top-level quote, +1 per enclosing quote inside the body.</param>
/// <param name="LinkKind">msg, topic or profile (from the cite link), else null.</param>
public sealed record Quote(int Seq, int Depth, string Header, string? Author, string? LinkKind, long? MsgId, long? TopicId, long? MemberId, ParsedTime? Time);

/// <param name="Kind">attachment, msg, topic, profile, board, forum, external or other.</param>
public sealed record PostLink(int Seq, string Href, string Text, string Kind, long? TargetId);

/// <param name="Kind">image or embed. URLs only, never fetched.</param>
public sealed record Media(int Seq, string Kind, string Url);

public sealed record Mention(int Seq, long? MemberId, string Name);

/// <param name="Normalised">The body for the version hash: cites replaced by their parsed meaning, URLs proxy-decoded and
/// stripped of session strings, whitespace collapsed (D40).</param>
public sealed record BodyInfo(string Text, string TextNoQuotes, IReadOnlyList<Quote> Quotes, IReadOnlyList<PostLink> Links,
    IReadOnlyList<Media> Media, IReadOnlyList<Mention> Mentions, IReadOnlyList<long> InlineAttachments, string Normalised);

/// <summary>
/// A post body on its own (brief §8.12 "Posts", Py-D43): the exact served slice is parsed alone, after escaping any
/// <c>&lt;</c> that doesn't start a known element or a comment (imported Hive posts contain "&lt;HUGS&gt;", "&lt;&lt;&lt;" and
/// the like), so broken markup in one post can't affect another.
/// </summary>
public sealed class BodyParser(string baseUrl, TimeParser times)
{
    private const string Known = "a|abbr|acronym|address|area|article|aside|audio|b|bdi|bdo|big|blink|blockquote|br|button|canvas|caption|center|cite|" +
        "code|col|colgroup|dd|del|details|dfn|div|dl|dt|em|embed|fieldset|figcaption|figure|font|footer|form|h1|h2|h3|h4|h5|h6|header|hr|i|" +
        "iframe|img|input|ins|kbd|label|legend|li|map|mark|marquee|nobr|noscript|object|ol|optgroup|option|p|param|pre|q|s|samp|script|section|" +
        "select|small|source|span|strike|strong|style|sub|summary|sup|table|tbody|td|textarea|tfoot|th|thead|time|tr|track|tt|u|ul|var|video|" +
        "wbr|html|head|body|title|meta|link|base|nav|main|svg";
    private static readonly Regex Stray = new(@"<(?!/?(?:" + Known + @")\b|!--)", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex Dlattach = new(@"[?;&]action=dlattach;(?:topic=[\d.]+;)?attach=(\d+)(;image)?(;thumb)?", RegexOptions.Compiled);
    private static readonly Regex MsgParam = new(@"[?;&]msg=(\d+)(?:$|[#;&])", RegexOptions.Compiled);
    private static readonly Regex Session = new(@"[;&?][a-f0-9]{5,12}=[a-f0-9]{32}\b|PHPSESSID=[\w-]+|sesc=\w+", RegexOptions.Compiled);
    private static readonly Regex ProxyRx = new(@"/proxy\.php\?request=([^&;#]+)", RegexOptions.Compiled);
    private static readonly Regex SpacesTabs = new(@"[ \t]+", RegexOptions.Compiled);
    private static readonly Regex Blank = new(@"\n{3,}", RegexOptions.Compiled);
    private static readonly HashSet<string> Blocks = new(StringComparer.Ordinal)
        { "div", "p", "blockquote", "ul", "ol", "li", "table", "tr", "hr", "h1", "h2", "h3", "h4", "h5", "h6", "pre", "dl", "dt", "dd", "center", "cite", "code" };

    private readonly string _host = new Uri(baseUrl).Host;
    private readonly string _bareHost = new Uri(baseUrl).Host.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? new Uri(baseUrl).Host[4..] : new Uri(baseUrl).Host;

    public static string EscapeStray(string body) => Stray.Replace(body, "&lt;");

    public BodyInfo Parse(long msgId, string bodyHtml, DateTimeOffset? serverDate)
    {
        var doc = Html.Parse($"<html><body><div id=\"msg_{msgId}\">{EscapeStray(bodyHtml)}</div></body></html>");
        var root = doc.Body ?? throw new UnexpectedStructure($"msg {msgId}: body didn't parse");

        var quotes = new List<Quote>();
        var cites = new Dictionary<IElement, string>(); // cite → normalised replacement
        foreach (var bq in root.QuerySelectorAll("blockquote").Where(IsQuote))
        {
            var q = ReadQuote(msgId, bq, quotes.Count + 1, serverDate);
            quotes.Add(q);
            if (bq.Children.FirstOrDefault(c => c.LocalName == "cite") is { } cite)
                cites[cite] = $"quote|{q.Author}|{(q.LinkKind is null ? "" : $"{q.LinkKind}:{q.MsgId ?? q.TopicId ?? q.MemberId}")}|{q.Time?.Utc}";
        }

        var links = new List<PostLink>();
        var mentions = new List<Mention>();
        foreach (var a in root.QuerySelectorAll("a[href]"))
        {
            if (a.Closest("cite") is not null) continue;
            var href = Attr(a, "href");
            if (a.ClassList.Contains("mention"))
            {
                mentions.Add(new Mention(mentions.Count + 1, Links.Profile(href), TextOf(a).TrimStart('@')));
                continue;
            }
            var (kind, id) = Classify(href);
            links.Add(new PostLink(links.Count + 1, href, TextOf(a), kind, id));
        }

        var media = new List<Media>();
        var inline = new List<long>();
        foreach (var el in root.QuerySelectorAll("img, iframe[src]")) // document order
        {
            if (el.LocalName == "iframe") { media.Add(new Media(media.Count + 1, "embed", Unproxy(Attr(el, "src")))); continue; }
            if (el.ClassList.Contains("smiley")) continue;
            var src = Unproxy(Attr(el, "src"));
            if (Dlattach.Match(src) is { Success: true } m) inline.Add(Long(m.Groups[1].Value));
            else if (src.Length > 0) media.Add(new Media(media.Count + 1, "image", src));
        }

        return new BodyInfo(TextFrom(root, quotes: true), TextFrom(root, quotes: false), quotes, links, media, mentions,
            inline.Distinct().ToList(), Normalise(root, cites));
    }

    private static bool IsQuote(IElement e) => e.LocalName == "blockquote" && !e.ClassList.Contains("bbc_code");

    private Quote ReadQuote(long msgId, IElement bq, int seq, DateTimeOffset? serverDate)
    {
        var depth = 1;
        for (var p = bq.ParentElement; p is not null; p = p.ParentElement)
            if (IsQuote(p)) depth++;
        var cite = bq.Children.FirstOrDefault(c => c.LocalName == "cite");
        if (cite is null)
        {
            if (bq.ClassList.Any(c => c.StartsWith("bbc_", StringComparison.Ordinal)))
                throw new UnexpectedStructure($"msg {msgId}: quote {seq} has no cite");
            return new Quote(seq, depth, Collapse(Attr(bq, "title")), null, null, null, null, null, null); // imported HTML quote
        }
        var header = TextOf(cite);
        string? kind = null;
        long? msg = null, topic = null, member = null;
        var a = cite.QuerySelector("a[href]");
        if (a is not null && !(a.ClassList.Contains("bbc_link") && !TextOf(a).StartsWith("Quote", StringComparison.Ordinal)))
        {
            var href = Attr(a, "href");
            if (Links.Topic(href) is { } t)
            {
                topic = t.TopicId;
                if (t.Msg is { } m) { kind = "msg"; msg = m; }
                else kind = "topic";
            }
            else if (MsgParam.Match(href) is { Success: true } mm) { kind = "msg"; msg = Long(mm.Groups[1].Value); }
            else if (Links.Profile(href) is { } u) { kind = "profile"; member = u; }
            else throw new UnexpectedStructure($"msg {msgId}: quote {seq} links to '{href}'");
        }
        else a = null;

        if (header is "Quote" or "Quote:") return new Quote(seq, depth, header, null, kind, msg, topic, member, null);
        const string from = "Quote from:";
        if (!header.StartsWith(from, StringComparison.Ordinal)) throw new UnexpectedStructure($"msg {msgId}: quote header '{header}'");
        var rest = header[from.Length..].Trim();
        ParsedTime? time = null;
        var author = rest;
        // "AUTHOR on TIME": the longest trailing time after " on "
        for (var i = rest.IndexOf(" on ", StringComparison.Ordinal); i >= 0; i = rest.IndexOf(" on ", i + 1, StringComparison.Ordinal))
            if (times.Parse(rest[(i + 4)..], serverDate) is { } t)
            {
                time = t;
                author = rest[..i].Trim();
                break;
            }
        return new Quote(seq, depth, header, author, kind, msg, topic, member, time);
    }

    private bool OnForum(string href)
    {
        if (href.StartsWith('/') && !href.StartsWith("//", StringComparison.Ordinal)) return true;
        if (!Uri.TryCreate(href, UriKind.Absolute, out var u)) return false;
        return u.Host.Equals(_host, StringComparison.OrdinalIgnoreCase) || u.Host.Equals(_bareHost, StringComparison.OrdinalIgnoreCase);
    }

    public (string Kind, long? Id) Classify(string href)
    {
        if (href.StartsWith("//", StringComparison.Ordinal)) href = "https:" + href; // protocol-relative
        if (Dlattach.Match(href) is { Success: true } d) return ("attachment", Long(d.Groups[1].Value));
        var on = OnForum(href);
        if (on && Links.Topic(href) is { } t) return t.Msg is { } m ? ("msg", m) : ("topic", t.TopicId);
        if (on && MsgParam.Match(href) is { Success: true } mm) return ("msg", Long(mm.Groups[1].Value));
        if (on && Links.Profile(href) is { } u) return ("profile", u);
        if (on && Links.Board(href) is { } b) return ("board", b.Id);
        if (on) return ("forum", null);
        if (href.StartsWith("http://", StringComparison.OrdinalIgnoreCase) || href.StartsWith("https://", StringComparison.OrdinalIgnoreCase)
            || href.StartsWith("ftp://", StringComparison.OrdinalIgnoreCase)) return ("external", null);
        return ("other", null);
    }

    /// <summary>proxy.php?request=URL-ENCODED → the original URL (the image proxy is off here, but decode it if seen).</summary>
    public static string Unproxy(string url) =>
        ProxyRx.Match(url) is { Success: true } m ? Uri.UnescapeDataString(m.Groups[1].Value) : url;

    private static string Normalise(IElement root, Dictionary<IElement, string> cites)
    {
        // Normalise runs last on a disposable DOM; mutate in place instead of deep-cloning.
        foreach (var (cite, repl) in cites)
            if (cite.Parent is not null)
                cite.Replace(root.Owner!.CreateTextNode(repl));
        foreach (var e in root.QuerySelectorAll("[src],[href]"))
        {
            if (e.GetAttribute("src") is { } src) e.SetAttribute("src", Session.Replace(Unproxy(src), ""));
            if (e.GetAttribute("href") is { } href) e.SetAttribute("href", Session.Replace(Unproxy(href), ""));
        }
        return Collapse(root.InnerHtml);
    }

    /// <summary>Readable text: br and block elements become line breaks, smileys their alt text, images [image].</summary>
    public static string TextFrom(IElement root, bool quotes)
    {
        var sb = new StringBuilder();
        Walk(root, sb, quotes);
        var lines = sb.ToString().Replace(' ', ' ').Replace("\r", "", StringComparison.Ordinal).Split('\n')
            .Select(l => SpacesTabs.Replace(l, " ").Trim());
        return Blank.Replace(string.Join('\n', lines), "\n\n").Trim();
    }

    private static void Walk(INode n, StringBuilder sb, bool quotes)
    {
        foreach (var c in n.ChildNodes)
        {
            if (c is IText t) { sb.Append(t.Data); continue; }
            if (c is not IElement e) continue;
            var name = e.LocalName;
            if (name is "script" or "style" || e.ClassList.Contains("codeheader")) continue;
            if (!quotes && IsQuote(e)) continue;
            switch (name)
            {
                case "br": sb.Append('\n'); continue;
                case "img": sb.Append(e.ClassList.Contains("smiley") ? Attr(e, "alt") : "[image]"); continue;
                case "iframe": sb.Append("[embed]"); continue;
            }
            var block = Blocks.Contains(name);
            if (block) sb.Append('\n');
            Walk(e, sb, quotes);
            if (block) sb.Append('\n');
            if (name is "td" or "th") sb.Append('\t');
        }
    }
}
