using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using AngleSharp.Dom;
using static Paperwasp.Parsers.Html;

namespace Paperwasp.Parsers;

/// <param name="SizeBytes">Approximate (the page rounds: "27.74 KB", 1024-based).</param>
/// <param name="CountKind">downloaded or viewed.</param>
public sealed record PostAttachment(long AttachId, string Name, string SizeText, long? SizeBytes, int? Width, int? Height, bool IsImage,
    long? ThumbId, string? CountKind, long? Count);

public sealed record PostEdit(ParsedTime Time, string By, string? Reason);

/// <param name="Counter">Position in the topic as served (0 = first post): derived and unstable.</param>
/// <param name="BodyHtml">The exact served slice between the body's opening tag and its closing &lt;/div&gt;, trimmed.</param>
/// <param name="ContentHash">The version hash (D40): subject, normalised body, attachments (no counts) and edit.</param>
public sealed record ParsedPost(long MsgId, long Counter, bool Approved, Person Author, string? Group, string? PostGroup, string? Title,
    long? PostCount, string? Blurb, string? AvatarUrl, IReadOnlyList<KeyValuePair<string, string>> Custom, string Subject, ParsedTime Posted,
    PostEdit? Edit, string BodyHtml, BodyInfo Body, IReadOnlyList<PostAttachment> Attachments, long Likes, bool LikedByMe,
    string? SignatureHtml, bool IsIgnored, string ContentHash);

public sealed record ParsedTopicPage(TopicPage Structure, long? BoardId, IReadOnlyList<ParsedPost> Posts);

/// <summary>
/// The full post parser used by the extractor (brief §8.12 "Posts"; Themes/default/Display.template.php). The page
/// template is parsed once with every body and signature cut out (div counting, Py-D43); each body is then taken as
/// the exact served slice and parsed on its own. Anything not in the expected form throws
/// <see cref="UnexpectedStructure"/>: a page is extracted whole or not at all.
/// </summary>
public sealed class PostsParser(string baseUrl, TimeParser times)
{
    public const string Version = "posts-cs2";

    private readonly BodyParser _bodies = new(baseUrl, times);
    private static readonly Regex PostCount = new(@"^Posts:\s*(.+)$", RegexOptions.Compiled);
    private static readonly Regex LastEdit = new(@"^Last Edit:\s*(.+?)\s+by\s+(.+)$", RegexOptions.Compiled | RegexOptions.Singleline);
    private static readonly Regex Size = new(@"^([\d.,]+)\s*(B|bytes|KB|MB|GB)$", RegexOptions.Compiled);
    private static readonly Regex Dims = new(@"^(\d+)\s*x\s*(\d+)$", RegexOptions.Compiled);
    private static readonly Regex CountRx = new(@"^(downloaded|viewed)\s+([\d,.]+)\s+times?$", RegexOptions.Compiled);
    private static readonly Regex DimsSplit = new(@",\s*(?=\d+\s*x\s*\d+\s*$)", RegexOptions.Compiled);
    private static readonly Regex Dlattach = new(@"[?;&]action=dlattach;(?:topic=[\d.]+;)?attach=(\d+)", RegexOptions.Compiled);
    private static readonly Regex MsgHrefRx = new(@"[?;&]msg=(\d+)(?:$|[#;&])", RegexOptions.Compiled);
    private static readonly Regex LikeRx = new(@"^(?:(You)(?: and (\d[\d,.]*) (?:other )?(?:person|people|others?))?|(\d[\d,.]*) (?:person|people)) like", RegexOptions.Compiled);

    public ParsedTopicPage Parse(string text, long expectedTopic, DateTimeOffset? serverDate)
    {
        var doc = Html.Parse(TopicStructure.WithoutUserContent(text));
        var page = TopicStructure.Parse(doc, expectedTopic);
        var postsDiv = One(doc, "div#forumposts", "#forumposts");
        var posts = page.Posts.Select(slot => Post(text, postsDiv, slot, serverDate)).ToList();
        long? board = null;
        if (doc.QuerySelector("div.navigate_section") is { } nav)
            foreach (var a in nav.QuerySelectorAll("a[href]"))
                if (Links.Board(a.GetAttribute("href")) is { } b) board = b.Id;
        return new ParsedTopicPage(page, board, posts);
    }

    private static IEnumerable<IElement> Own(IElement post, string selector) =>
        post.QuerySelectorAll(selector).Where(e => TopicStructure.NearestPost(e) == post);

    private static IElement OwnOne(IElement post, string selector, string what)
    {
        var l = Own(post, selector).ToList();
        return l.Count == 1 ? l[0] : throw new UnexpectedStructure($"expected exactly one {what}, found {l.Count}");
    }

    private static IElement? OwnMaybe(IElement post, string selector, string what)
    {
        var l = Own(post, selector).ToList();
        return l.Count switch { 0 => null, 1 => l[0], _ => throw new UnexpectedStructure($"expected at most one {what}, found {l.Count}") };
    }

    private ParsedPost Post(string text, IElement postsDiv, PostSlot slot, DateTimeOffset? serverDate)
    {
        var id = slot.MsgId;
        var div = postsDiv.QuerySelectorAll($"div[id='msg{id}']").Single();
        string W(string what) => $"msg {id}: {what}";

        // poster
        var poster = OwnOne(div, "div.poster", W("poster"));
        var h4 = Kid(poster, "h4") ?? throw new UnexpectedStructure(W("poster has no h4"));
        var author = Links.PersonIn(h4) ?? throw new UnexpectedStructure(W("no author"));
        var info = Kid(poster, "ul", "user_info");
        string? Li(string cls) => info is null ? null : Kid(info, "li", cls) is { } li ? TextOf(li) : null;
        var group = Li("membergroup");
        if (author.MemberId is null && group is not (null or "" or "Guest"))
            throw new UnexpectedStructure(W($"unlinked author '{author.Name}' in group '{group}'"));
        long? postCount = null;
        if (Li("postcount") is { } pc)
            postCount = PostCount.Match(pc) is { Success: true } pm ? ParseCount(pm.Groups[1].Value, W("post count")) : throw new UnexpectedStructure(W($"post count '{pc}'"));
        var avatar = info?.QuerySelector("img.avatar") is { } img ? BodyParser.Unproxy(Attr(img, "src")) : null;
        var custom = poster.QuerySelectorAll(".custom")
            .Select(e => new KeyValuePair<string, string>(e.ClassList.FirstOrDefault(c => c != "custom") ?? "custom", TextOf(e))).ToList();

        // subject, time, edit
        var subject = TextOf(OwnOne(div, $"[id='subject_{id}']", W("subject")));
        var timeLinks = Own(div, "div.postinfo > a.smalltext")
            .Where(a => MsgHrefRx.Match(Attr(a, "href")) is { Success: true } mm && Long(mm.Groups[1].Value) == id).ToList();
        if (timeLinks.Count != 1) throw new UnexpectedStructure(W($"expected one post time link, found {timeLinks.Count}"));
        var posted = times.Parse(TextOf(timeLinks[0]), serverDate) ?? throw new UnexpectedStructure(W($"post time '{TextOf(timeLinks[0])}'"));
        var edit = Edit(OwnOne(div, $"[id='modified_{id}']", W("edit marker")), serverDate, W);

        // body and signature: exact served slices
        var (_, bStart, bClose) = TopicStructure.BodySpan(text, id);
        var bodyHtml = text[bStart..bClose].Trim();
        var body = _bodies.Parse(id, bodyHtml, serverDate);
        string? sig = null;
        if (OwnMaybe(div, $"[id='msg_{id}_signature']", W("signature")) is not null)
        {
            var tag = $"<div class=\"signature\" id=\"msg_{id}_signature\">";
            var i = text.IndexOf(tag, StringComparison.Ordinal);
            if (i < 0) throw new UnexpectedStructure(W("signature tag not in the expected form"));
            sig = text[(i + tag.Length)..TopicStructure.MatchingClose(text, i + tag.Length)].Trim();
        }

        var attachments = OwnMaybe(div, $"[id='msg_{id}_footer']", W("attachment footer")) is { } footer
            ? footer.QuerySelectorAll("div.attached").Select(a => Attachment(a, W)).ToList()
            : [];
        if (attachments.GroupBy(a => a.AttachId).FirstOrDefault(g => g.Count() > 1) is { } dup)
            throw new UnexpectedStructure(W($"attachment {dup.Key} listed twice"));

        long likes = 0;
        var likedByMe = false;
        if (OwnMaybe(div, "li.like_count", W("like count")) is { } lc)
        {
            var lt = TextOf(lc);
            var lm = LikeRx.Match(lt);
            if (!lm.Success) throw new UnexpectedStructure(W($"likes '{lt}'"));
            if (lm.Groups[1].Success) { likedByMe = true; likes = 1 + (lm.Groups[2].Success ? ParseCount(lm.Groups[2].Value, W("likes")) : 0); }
            else likes = ParseCount(lm.Groups[3].Value, W("likes"));
        }

        var ignored = Own(div, $"[id='msg_{id}_ignored_prompt']").Any();
        return new ParsedPost(id, slot.Counter, slot.Approved, author, group, Li("postgroup"), Li("title"), postCount, Li("blurb"), avatar, custom,
            subject, posted, edit, bodyHtml, body, attachments, likes, likedByMe, sig, ignored, Hash(subject, body.Normalised, attachments, edit));
    }

    private PostEdit? Edit(IElement span, DateTimeOffset? serverDate, Func<string, string> w)
    {
        if (span.QuerySelector("span.lastedit") is null)
        {
            if (TextOf(span).Length > 0) throw new UnexpectedStructure(w($"edit marker without 'Last Edit': '{TextOf(span)}'"));
            return null;
        }
        string? reason = null;
        var main = new StringBuilder();
        var after = new StringBuilder();
        var seenReason = false;
        foreach (var n in span.ChildNodes)
        {
            if (n is IElement e && e.Id == "reason") { seenReason = true; continue; }
            (seenReason ? after : main).Append(n.TextContent);
        }
        if (seenReason) reason = Collapse(after.ToString()).TrimStart(':').Trim();
        var m = LastEdit.Match(Collapse(main.ToString()));
        if (!m.Success) throw new UnexpectedStructure(w($"edit marker '{TextOf(span)}'"));
        var t = times.Parse(m.Groups[1].Value, serverDate) ?? throw new UnexpectedStructure(w($"edit time '{m.Groups[1].Value}'"));
        return new PostEdit(t, m.Groups[2].Value.Trim(), reason);
    }

    private static PostAttachment Attachment(IElement attached, Func<string, string> w)
    {
        var bot = Kid(attached, "div", "attachments_bot") ?? throw new UnexpectedStructure(w("attachment without attachments_bot"));
        var link = bot.QuerySelectorAll("a[href]").FirstOrDefault(a => Dlattach.IsMatch(Attr(a, "href")))
            ?? throw new UnexpectedStructure(w("attachment without a download link"));
        var aid = Long(Dlattach.Match(Attr(link, "href")).Groups[1].Value);
        var name = link.TextContent.Trim().TrimStart('*').Trim();
        var top = Kid(attached, "div", "attachments_top");
        long? thumb = null;
        if (top?.QuerySelector("img[src]") is { } ti && Dlattach.Match(Attr(ti, "src")) is { Success: true } tm && Long(tm.Groups[1].Value) != aid)
            thumb = Long(tm.Groups[1].Value);

        // the text after the link: lines split by <br>
        var sb = new StringBuilder();
        var past = false;
        foreach (var n in bot.ChildNodes)
        {
            if (n == link) { past = true; continue; }
            if (!past) continue;
            if (n is IElement { LocalName: "br" }) sb.Append('\n');
            else sb.Append(n.TextContent);
        }
        string? sizeText = null;
        long? bytes = null, count = null;
        int? width = null, height = null;
        string? countKind = null;
        foreach (var raw in sb.ToString().Split('\n').SelectMany(l => DimsSplit.Split(l)).Select(l => Collapse(l)).Where(l => l.Length > 0))
        {
            if (Size.Match(raw) is { Success: true } sm)
            {
                sizeText = raw;
                var num = double.Parse(sm.Groups[1].Value.Replace(",", "", StringComparison.Ordinal), CultureInfo.InvariantCulture);
                var mult = sm.Groups[2].Value switch { "KB" => 1024d, "MB" => 1024d * 1024, "GB" => 1024d * 1024 * 1024, _ => 1d };
                bytes = (long)Math.Round(num * mult);
            }
            else if (Dims.Match(raw) is { Success: true } dm) { width = Int(dm.Groups[1].Value); height = Int(dm.Groups[2].Value); }
            else if (CountRx.Match(raw) is { Success: true } cm) { countKind = cm.Groups[1].Value; count = ParseCount(cm.Groups[2].Value, w("attachment count")); }
            else throw new UnexpectedStructure(w($"attachment {aid}: '{raw}'"));
        }
        if (sizeText is null) throw new UnexpectedStructure(w($"attachment {aid} has no size"));
        return new PostAttachment(aid, name, sizeText, bytes, width, height, top is not null, thumb, countKind, count);
    }

    /// <summary>SHA-256 of canonical JSON with sorted keys (D40). Likes, counts, position and poster details are excluded.</summary>
    public static string Hash(string subject, string normalisedBody, IReadOnlyList<PostAttachment> attachments, PostEdit? edit)
    {
        using var ms = new MemoryStream();
        using (var j = new Utf8JsonWriter(ms))
        {
            j.WriteStartObject();
            j.WriteStartArray("attachments");
            foreach (var a in attachments.OrderBy(a => a.AttachId))
            {
                j.WriteStartArray();
                j.WriteNumberValue(a.AttachId);
                j.WriteStringValue(a.Name);
                j.WriteStringValue(a.SizeText);
                if (a.Width is { } wd) j.WriteNumberValue(wd); else j.WriteNullValue();
                if (a.Height is { } ht) j.WriteNumberValue(ht); else j.WriteNullValue();
                j.WriteEndArray();
            }
            j.WriteEndArray();
            j.WriteString("body", normalisedBody);
            if (edit is null) j.WriteNull("edit");
            else
            {
                j.WriteStartArray("edit");
                j.WriteStringValue(edit.Time.Utc);
                j.WriteStringValue(edit.By);
                if (edit.Reason is null) j.WriteNullValue(); else j.WriteStringValue(edit.Reason);
                j.WriteEndArray();
            }
            j.WriteString("subject", Collapse(subject));
            j.WriteEndObject();
        }
        return Convert.ToHexStringLower(SHA256.HashData(ms.ToArray()));
    }
}
