using System.Text.RegularExpressions;
using AngleSharp.Dom;
using static Paperwasp.Parsers.Html;

namespace Paperwasp.Parsers;

/// <summary>A link to a topic: a page offset, a msg, or the "new" marker.</summary>
public sealed record TopicLink(long TopicId, long? Start, long? Msg, bool IsNew);

/// <summary>A member link (MemberId set) or a plain name (a guest or deleted member).</summary>
public sealed record Person(long? MemberId, string Name);

/// <summary>
/// Typed references from scraped links (brief §3.1: the fetcher never follows a scraped link). Both URL styles
/// are accepted (queryless <c>/board,3.50.html</c> and <c>?board=3.50</c>), so a change of the admin setting
/// can't silently lose links.
/// </summary>
public static class Links
{
    private static readonly Regex BoardRx = new(@"(?:/board,|[?;&]board=)(\d+)\.(\d+)(?:\.html)?(?:$|[#;&/?])", RegexOptions.Compiled);
    private static readonly Regex TopicRx = new(@"(?:/topic,|[?;&]topic=)(\d+)\.(\d+|msg\d+|new)(?:\.html)?(?:$|[#;&/?])", RegexOptions.Compiled);
    private static readonly Regex ProfileRx = new(@"[?;&]action=profile;(?:area=summary;)?u=(\d+)(?:$|[#;&])", RegexOptions.Compiled);

    /// <summary>(board, start) of a board link, else null.</summary>
    public static (long Id, long Start)? Board(string? href) =>
        BoardRx.Match(href ?? "") is { Success: true } m ? (Long(m.Groups[1].Value), Long(m.Groups[2].Value)) : null;

    public static TopicLink? Topic(string? href)
    {
        var m = TopicRx.Match(href ?? "");
        if (!m.Success) return null;
        var t = Long(m.Groups[1].Value);
        var rest = m.Groups[2].Value;
        if (rest == "new") return new TopicLink(t, null, null, true);
        if (rest.StartsWith("msg", StringComparison.Ordinal)) return new TopicLink(t, null, Long(rest[3..]), false);
        return new TopicLink(t, Long(rest), null, false);
    }

    public static long? Profile(string? href) =>
        ProfileRx.Match(href ?? "") is { Success: true } m ? Long(m.Groups[1].Value) : null;

    /// <summary>The first profile link inside the element, else its plain text (null when empty).</summary>
    public static Person? PersonIn(IElement? container)
    {
        if (container is null) return null;
        foreach (var a in container.QuerySelectorAll("a"))
            if (Profile(a.GetAttribute("href")) is { } id)
                return new Person(id, TextOf(a));
        var name = TextOf(container);
        return name.Length > 0 ? new Person(null, name) : null;
    }
}
