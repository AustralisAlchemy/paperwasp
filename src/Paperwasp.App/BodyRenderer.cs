using System.Text.RegularExpressions;
using AngleSharp.Dom;
using Ganss.Xss;
using Paperwasp.Parsers;

namespace Paperwasp.App;

/// <summary>
/// Archived post HTML is untrusted (brief §10): it is parsed on its own (stray '&lt;' escaped, as the post parser does),
/// images and embeds become links (nothing is ever loaded from another site; the CSP would block it anyway), links to
/// the forum point at the local copy, then HtmlSanitizer keeps only safe markup.
/// </summary>
public sealed class BodyRenderer
{
    private static readonly Regex MsgParam = new(@"[?;&]msg=(\d+)(?:$|[#;&])", RegexOptions.Compiled);
    private readonly string _host;
    private readonly HtmlSanitizer _sanitizer;

    public BodyRenderer(string forumBaseUrl)
    {
        var host = new Uri(forumBaseUrl).Host;
        _host = host.StartsWith("www.", StringComparison.OrdinalIgnoreCase) ? host[4..] : host;
        _sanitizer = new HtmlSanitizer();
        _sanitizer.AllowedTags.Remove("img");
        foreach (var t in new[] { "form", "input", "button", "select", "option", "textarea", "iframe", "object", "embed", "video", "audio", "source", "track", "picture" })
            _sanitizer.AllowedTags.Remove(t);
        _sanitizer.AllowedAttributes.Add("class");
        _sanitizer.AllowedAttributes.Add("rel");
        _sanitizer.AllowedAttributes.Add("target");
        _sanitizer.AllowedSchemes.Clear();
        foreach (var s in new[] { "http", "https", "ftp", "mailto" }) _sanitizer.AllowedSchemes.Add(s);
        _sanitizer.KeepChildNodes = true;
    }

    /// <summary>True for a URL on the forum's host (www. or bare, http or https).</summary>
    public bool OnForum(string? url) =>
        Uri.TryCreate(url, UriKind.Absolute, out var u) && u.Scheme is "http" or "https"
        && (u.Host.Equals(_host, StringComparison.OrdinalIgnoreCase) || u.Host.Equals("www." + _host, StringComparison.OrdinalIgnoreCase));

    /// <summary>The local page for a forum link, or null when there is none (other forum pages stay links to the forum).</summary>
    public string? LocalFor(string href)
    {
        if (!OnForum(href)) return null;
        if (href.Contains("dlattach", StringComparison.OrdinalIgnoreCase)) return null;
        if (MsgParam.Match(href) is { Success: true } mm) return $"/post/{mm.Groups[1].Value}";
        if (Links.Topic(href) is { } t)
            return t.Msg is { } m ? $"/post/{m}" : $"/topic/{t.TopicId}" + (t.Start is > 0 and { } st ? $"?start={st}" : "");
        if (Links.Board(href) is { } b) return $"/board/{b.Id}";
        if (Links.Profile(href) is { } p) return $"/member/{p}";
        return null;
    }

    private static string Short(string url)
    {
        var u = url.Length > 70 ? url[..67] + "..." : url;
        return u;
    }

    public string Render(string? html)
    {
        if (string.IsNullOrWhiteSpace(html)) return "";
        var doc = Html.Parse("<html><body><div id=\"paperwasp-body\">" + BodyParser.EscapeStray(html) + "</div></body></html>");
        var root = doc.GetElementById("paperwasp-body")!;
        foreach (var img in root.QuerySelectorAll("img").ToList())
        {
            var src = BodyParser.Unproxy(img.GetAttribute("src") ?? "");
            if (img.ClassList.Contains("smiley"))
            {
                img.Replace(doc.CreateTextNode(img.GetAttribute("alt") ?? ""));
                continue;
            }
            if (src.Contains("dlattach", StringComparison.OrdinalIgnoreCase))
            {
                img.Replace(doc.CreateTextNode("[attached image]"));
                continue;
            }
            var a = doc.CreateElement("a");
            a.SetAttribute("href", src);
            a.ClassList.Add("ext-media");
            a.TextContent = "[image: " + Short(src) + "]";
            img.Replace(a);
        }
        foreach (var e in root.QuerySelectorAll("iframe, embed, object, video, audio").ToList())
        {
            var src = e.GetAttribute("src") ?? e.GetAttribute("data") ?? e.QuerySelector("source")?.GetAttribute("src") ?? "";
            var a = doc.CreateElement("a");
            a.SetAttribute("href", src);
            a.ClassList.Add("ext-media");
            a.TextContent = "[embedded: " + Short(src) + "]";
            e.Replace(a);
        }
        foreach (var a in root.QuerySelectorAll("a[href]").ToList())
        {
            var href = a.GetAttribute("href")!;
            if (LocalFor(href) is { } local)
            {
                a.SetAttribute("href", local);
                a.RemoveAttribute("target");
                continue;
            }
            if (href.Contains("dlattach", StringComparison.OrdinalIgnoreCase) && OnForum(href))
            {
                a.RemoveAttribute("href"); // attachment files aren't in the archive (metadata only)
                continue;
            }
            a.SetAttribute("rel", "noopener noreferrer nofollow");
            a.SetAttribute("target", "_blank");
        }
        return _sanitizer.Sanitize(root.InnerHtml);
    }
}
