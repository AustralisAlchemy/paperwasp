using System.Text.RegularExpressions;
using AngleSharp.Dom;
using static Paperwasp.Parsers.Html;

namespace Paperwasp.Parsers;

/// <param name="Registered">yyyy-mm-dd as shown, or empty.</param>
public sealed record MemberRow(long MemberId, string Name, string Position, string Registered, long PostCount, string? WebsiteUrl, bool Online);

public sealed record MemberListPage(long Start, IReadOnlyList<MemberRow> Rows, Pagination Pagination);

/// <param name="Fields">Standard labels by field name (text as shown): posts, personal_text, age, location, registered,
/// local_time, language, last_active, email, position, gender.</param>
/// <param name="Custom">Icon fields (e.g. gender) and labels that aren't standard.</param>
public sealed record Profile(long MemberId, string Name, string Position, string? AvatarUrl, string? WebsiteUrl, string? WebsiteTitle,
    bool? Online, IReadOnlyDictionary<string, string> Fields, IReadOnlyDictionary<string, string> Custom, string? SignatureHtml)
{
    /// <summary>"5,626 (1.061 per day)" → 5626.</summary>
    public long PostCount => Regex.Match(Fields.GetValueOrDefault("posts", ""), @"^([\d,.\s]+)") is { Success: true } m
        ? ParseCount(m.Groups[1].Value.Trim(), "post count")
        : throw new UnexpectedStructure($"post count '{Fields.GetValueOrDefault("posts")}'");
}

/// <summary>
/// Member list pages (action=mlist;sort=real_name;start=N, Themes/default/Memberlist.template.php) and profile
/// summaries (action=profile;u=N, Profile.template.php).
/// </summary>
public static class MembersParser
{
    public const string Version = "members-cs1";

    private static readonly Regex MlistStart = new(@"[?;&]action=mlist;sort=real_name;start=\d+(?:$|[#;&])", RegexOptions.Compiled);
    private static readonly Regex Date = new(@"^\d{4}-\d{2}-\d{2}$", RegexOptions.Compiled);
    private static readonly Regex AreaMember = new(@"[?;&]area=\w+;u=(\d+)", RegexOptions.Compiled);
    private static readonly string[] Columns = ["is_online", "real_name", "website_url", "id_group", "registered", "post_count"];

    public static readonly IReadOnlyDictionary<string, string> Standard = new Dictionary<string, string>
    {
        ["Posts"] = "posts", ["Personal text"] = "personal_text", ["Age"] = "age", ["Location"] = "location",
        ["Date registered"] = "registered", ["Local Time"] = "local_time", ["Language"] = "language",
        ["Last active"] = "last_active", ["Email"] = "email", ["Position"] = "position", ["Gender"] = "gender",
    };

    private static string FirstClass(IElement e) => e.ClassList.FirstOrDefault() ?? "";

    public static MemberListPage ParseList(string text, long expectedStart)
    {
        var doc = Html.Parse(text);
        var ml = One(doc, "div#memberlist", "#memberlist");
        var pag = Paging.Read(ml);
        foreach (var a in Paging.NavLinks(ml))
            if (!MlistStart.IsMatch(Attr(a, "href")))
                throw new UnexpectedStructure($"page link '{Attr(a, "href")}' isn't the name-sorted member list");
        var table = One(ml, "div#mlist table", "member table");
        var heads = table.QuerySelectorAll("thead > tr > th").ToList();
        var names = heads.Select(FirstClass).ToList();
        if (names.Count < Columns.Length || !names.Take(Columns.Length).SequenceEqual(Columns))
            throw new UnexpectedStructure($"member list columns [{string.Join(", ", names)}]");
        var sel = heads.Where(h => h.ClassList.Contains("selected")).ToList();
        if (sel.Count != 1 || !sel[0].ClassList.Contains("real_name")) throw new UnexpectedStructure("the member list isn't sorted by name");

        var rows = new List<MemberRow>();
        foreach (var tr in table.QuerySelectorAll("tbody > tr"))
        {
            var cell = new Dictionary<string, IElement>();
            foreach (var td in Kids(tr, "td")) cell.TryAdd(FirstClass(td), td);
            if (!cell.TryGetValue("real_name", out var nameCell)) throw new UnexpectedStructure("member row without a name cell");
            var a = MaybeOne(nameCell, "a", "profile link");
            if (Links.Profile(a?.GetAttribute("href")) is not { } mid)
                throw new UnexpectedStructure($"member row without a profile link: '{TextOf(nameCell)}'");
            var reg = TextOf(cell.GetValueOrDefault("registered"));
            if (reg.Length > 0 && !Date.IsMatch(reg)) throw new UnexpectedStructure($"member list: registration date '{reg}'");
            var pc = TextOf(cell.GetValueOrDefault("post_count"));
            var web = cell.GetValueOrDefault("website_url")?.QuerySelector("a")?.GetAttribute("href");
            var online = cell.GetValueOrDefault("is_online")?.QuerySelector("span.on") is not null;
            rows.Add(new MemberRow(mid, TextOf(a), TextOf(cell.GetValueOrDefault("id_group")), reg,
                pc.Length > 0 ? ParseCount(pc, "post count") : 0, web, online));
        }
        if (rows.Count == 0) throw new UnexpectedStructure("member list page has no members");
        if (pag.PerPage is { } pp && (long)(pag.CurrentPage - 1) * pp != expectedStart)
            throw new UnexpectedStructure($"member list page starts at {(long)(pag.CurrentPage - 1) * pp}, not {expectedStart}");
        return new MemberListPage(expectedStart, rows, pag);
    }

    public static Profile ParseProfile(string text, long expectedMember)
    {
        var doc = Html.Parse(text);
        var view = One(doc, "div#profileview", "#profileview");
        var menuHrefs = doc.QuerySelectorAll("div#genericmenu a").Select(a => Attr(a, "href")).ToList();
        var ids = new SortedSet<long>();
        foreach (var h in menuHrefs)
        {
            if (Links.Profile(h) is { } p) ids.Add(p);
            foreach (Match m in AreaMember.Matches(h)) ids.Add(Long(m.Groups[1].Value));
        }
        if (ids.Count != 1 || ids.Min != expectedMember)
            throw new UnexpectedStructure($"profile menu is for member(s) [{string.Join(", ", ids)}], not {expectedMember}");

        var basic = Kids(view, "div").FirstOrDefault(d => d.Id == "basicinfo") ?? throw new UnexpectedStructure("expected exactly one #basicinfo, found 0");
        var h4 = One(basic, "div.username > h4", "username heading");
        var pos = MaybeOne(h4, "span.position", "position");
        var name = Collapse(string.Concat(h4.ChildNodes.TakeWhile(n => n.NodeType == NodeType.Text).Select(n => n.TextContent)));
        if (name.Length == 0) throw new UnexpectedStructure("profile without a name");
        var avatar = basic.QuerySelector("img.avatar")?.GetAttribute("src");
        var custom = new Dictionary<string, string>(StringComparer.Ordinal);
        string? webUrl = null, webTitle = null;
        foreach (var li in basic.QuerySelectorAll("ul.icon_fields > li"))
        {
            if (li.QuerySelector("span.www") is { } www)
            {
                var a = li.QuerySelector("a");
                webUrl = a?.GetAttribute("href");
                webTitle = a?.GetAttribute("title") ?? www.GetAttribute("title");
                continue;
            }
            foreach (var span in li.QuerySelectorAll("span[title]"))
            {
                var icon = span.ClassList.FirstOrDefault(c => c != "main_icons");
                custom[icon is null ? "icon" : Regex.Replace(icon, @"_\d+$", "")] = Attr(span, "title");
            }
        }
        var status = basic.QuerySelector("span#userstatus span[title]");
        bool? online = status is null ? null : FirstClass(status) == "on";

        var detail = Kids(view, "div").FirstOrDefault(d => d.Id == "detailedinfo") ?? throw new UnexpectedStructure("expected exactly one #detailedinfo, found 0");
        var fields = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var dl in Kids(detail, "dl"))
        {
            var kids = dl.Children.Where(k => k.LocalName is "dt" or "dd").ToList();
            for (var i = 0; i < kids.Count;)
            {
                if (kids[i].LocalName != "dt") throw new UnexpectedStructure("profile details: a value without a label");
                var label = TextOf(kids[i]).TrimEnd(':').Trim();
                var hasValue = i + 1 < kids.Count && kids[i + 1].LocalName == "dd";
                var value = hasValue ? TextOf(kids[i + 1]) : "";
                i += hasValue ? 2 : 1;
                if (Standard.TryGetValue(label, out var key)) fields[key] = value;
                else if (label.Length > 0) custom[label] = value;
            }
        }
        if (!fields.ContainsKey("posts") || !fields.ContainsKey("registered"))
            throw new UnexpectedStructure("profile without post count or registration date");
        var sig = Kids(detail, "div", "signature").ToList() switch
        {
            [] => null,
            [var one] => SignatureHtml(one),
            _ => throw new UnexpectedStructure("expected at most one signature"),
        };
        return new Profile(expectedMember, name, TextOf(pos), avatar, webUrl, webTitle, online, fields, custom, sig);
    }

    /// <summary>Inner HTML without the first h5 ("Signature:"); null when empty.</summary>
    private static string? SignatureHtml(IElement sig)
    {
        var copy = (IElement)sig.Clone(true);
        copy.QuerySelector("h5")?.Remove();
        var html = copy.InnerHtml.Trim();
        return html.Length > 0 ? html : null;
    }
}
