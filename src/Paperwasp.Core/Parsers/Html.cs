using System.Text.RegularExpressions;
using AngleSharp.Dom;
using AngleSharp.Html.Parser;

namespace Paperwasp.Parsers;

/// <summary>
/// Shared parsing helpers. Parsers are pure functions (page text in, records out) and throw
/// <see cref="UnexpectedStructure"/> rather than return partial data. AngleSharp's HTML5 parser is used as is
/// (brief §6 item 6): user content that could upset the tree is cut out before parsing (TopicStructure).
/// </summary>
public static class Html
{
    private static readonly HtmlParser Parser = new();
    private static readonly Regex Ws = new(@"\s+", RegexOptions.Compiled);
    private static readonly Regex CountRx = new(@"^[0-9]{1,3}(?:[,.  ][0-9]{3})*$|^[0-9]+$", RegexOptions.Compiled);

    public static IDocument Parse(string text)
    {
        if (string.IsNullOrWhiteSpace(text)) throw new UnexpectedStructure("empty page");
        return Parser.ParseDocument(text);
    }

    /// <summary>Exactly one match, else unexpected.</summary>
    public static IElement One(IParentNode root, string selector, string what)
    {
        var found = root.QuerySelectorAll(selector);
        if (found.Length != 1) throw new UnexpectedStructure($"expected exactly one {what}, found {found.Length}");
        return found[0];
    }

    /// <summary>At most one match, else unexpected.</summary>
    public static IElement? MaybeOne(IParentNode root, string selector, string what)
    {
        var found = root.QuerySelectorAll(selector);
        if (found.Length > 1) throw new UnexpectedStructure($"expected at most one {what}, found {found.Length}");
        return found.Length == 1 ? found[0] : null;
    }

    /// <summary>Direct child elements with this tag (lower case) and, optionally, this exact class token.</summary>
    public static IEnumerable<IElement> Kids(IElement e, string tag, string? cls = null) =>
        e.Children.Where(c => c.LocalName == tag && (cls is null || c.ClassList.Contains(cls)));

    public static IElement? Kid(IElement e, string tag, string? cls = null) => Kids(e, tag, cls).FirstOrDefault();

    public static IElement OneKid(IElement e, string tag, string cls, string what)
    {
        var k = Kids(e, tag, cls).ToList();
        if (k.Count != 1) throw new UnexpectedStructure($"expected exactly one {what}, found {k.Count}");
        return k[0];
    }

    /// <summary>Text content with whitespace runs (NBSP included) collapsed to one space, trimmed.</summary>
    public static string TextOf(INode? n) => n is null ? "" : Collapse(n.TextContent);

    public static string Collapse(string s) => Ws.Replace(s, " ").Trim();

    public static string InnerHtml(IElement? e) => e?.InnerHtml.Trim() ?? "";

    public static string Attr(IElement e, string name) => e.GetAttribute(name) ?? "";

    /// <summary>A count as SMF prints it, with thousands separators.</summary>
    public static long ParseCount(string s, string what)
    {
        s = s.Trim();
        if (!CountRx.IsMatch(s)) throw new UnexpectedStructure($"{what}: '{s}' isn't a count");
        return long.Parse(new string(s.Where(char.IsAsciiDigit).ToArray()), System.Globalization.CultureInfo.InvariantCulture);
    }

    public static bool IsDigits(string s) => s.Length > 0 && s.All(char.IsAsciiDigit);

    public static int Int(string s) => int.Parse(s, System.Globalization.CultureInfo.InvariantCulture);
    public static long Long(string s) => long.Parse(s, System.Globalization.CultureInfo.InvariantCulture);
}
