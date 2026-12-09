using System.Xml;
using System.Xml.Linq;

namespace Paperwasp.Parsers;

/// <param name="PosterId">Null for a guest or deleted member (id 0).</param>
/// <param name="TimeUtc">yyyy-MM-ddTHH:mm:ssZ from the time element's UTC attribute.</param>
public sealed record FeedPost(long MsgId, long TopicId, long BoardId, long? PosterId, string? TimeUtc);

/// <summary>
/// The recent-posts feed action=.xml;type=smf;sa=recent;limit=255 (Sources/News.php). Bodies are cut short, so the
/// feed is only ever a cross-check for new posts, never content. No DTD processing, no network; elements are
/// matched by local name, whatever their namespace.
/// </summary>
public static class FeedParser
{
    public const string Version = "feed-cs1";

    public static List<FeedPost> Parse(string text)
    {
        XDocument doc;
        try
        {
            var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Ignore, XmlResolver = null };
            using var reader = XmlReader.Create(new StringReader(text.TrimStart('﻿')), settings);
            doc = XDocument.Load(reader);
        }
        catch (XmlException e) { throw new UnexpectedStructure($"feed isn't well-formed XML: {e.Message}"); }
        var root = doc.Root ?? throw new UnexpectedStructure("feed has no root element");
        if (root.Name.LocalName != "xml-feed") throw new UnexpectedStructure($"feed root is <{root.Name.LocalName}>, not <smf:xml-feed>");
        var list = new List<FeedPost>();
        foreach (var p in Kids(root, "recent-post"))
        {
            var time = Kids(p, "time").FirstOrDefault();
            var utc = time?.Attribute("UTC")?.Value;
            var poster = Path(p, "poster", "id");
            list.Add(new FeedPost(Num(p, "msg ID", "id"), Num(p, "topic ID", "topic", "id"), Num(p, "board ID", "board", "id"),
                poster is not null && Html.IsDigits(poster.Trim()) && Html.Long(poster.Trim()) > 0 ? Html.Long(poster.Trim()) : null,
                string.IsNullOrWhiteSpace(utc) ? null : utc.Trim().Replace(' ', 'T') + "Z"));
        }
        return list;
    }

    private static IEnumerable<XElement> Kids(XElement e, string local) => e.Elements().Where(x => x.Name.LocalName == local);

    private static string? Path(XElement e, params string[] names)
    {
        XElement? cur = e;
        foreach (var n in names) cur = cur is null ? null : Kids(cur, n).FirstOrDefault();
        return cur?.Value;
    }

    private static long Num(XElement e, string what, params string[] names)
    {
        var t = Path(e, names)?.Trim();
        if (t is null || !Html.IsDigits(t)) throw new UnexpectedStructure($"feed post without a numeric {what}");
        return Html.Long(t);
    }
}
