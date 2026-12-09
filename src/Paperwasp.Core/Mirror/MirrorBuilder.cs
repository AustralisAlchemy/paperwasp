using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using AngleSharp.Dom;
using Microsoft.Data.Sqlite;
using Paperwasp.Config;
using Paperwasp.Net;
using Paperwasp.Parsers;
using Paperwasp.Storage;

namespace Paperwasp.Mirror;

/// <summary>A stored page the mirror writes: the newest class-1 copy of it.</summary>
public sealed record MirrorPage(string Kind, long? Id, long Start, long RawId, string FetchedAt)
{
    public string LocalPath => Kind switch
    {
        "board_index" => "index.html",
        "board" => $"boards/{Id}-{Start}.html",
        _ => $"topics/{Id}-{Start}.html",
    };
}

/// <summary>
/// Builds the offline mirror from the stored pages (brief §8.17, Py-D45/D48): finds the files the pages use (no
/// request), copies avatars already in the raw store, and rewrites each page so that links to mirrored pages, files and
/// attachments are relative, the account's own parts (user menu, alerts, buttons, quick reply, moderation) are gone,
/// every script is dropped (nothing in the mirror can contact the forum; posts with TeX show it as typed), and images
/// that aren't in the mirror are shown as links. Profiles, the member list and search stay links to the forum.
/// </summary>
public sealed class MirrorBuilder(AppConfig cfg, RawStore raw, SqliteConnection archive, MirrorStore store, MirrorAllowlist allow)
{
    private static readonly Regex AttrRx = new(@"\b(href|src)\s*=\s*(""[^""]*""|'[^']*')", RegexOptions.Compiled | RegexOptions.IgnoreCase);
    private static readonly Regex CssUrl = new(@"url\(\s*(?:""([^""]*)""|'([^']*)'|([^)\s]*))\s*\)|@import\s+(?:""([^""]+)""|'([^']+)')", RegexOptions.Compiled);
    private static readonly Regex UserDiv = new(@"<div class=""inner"" data-msgid=""(\d+)"" id=""msg_\1"">|<div class=""signature"" id=""msg_(\d+)_signature"">", RegexOptions.Compiled);
    private static readonly Regex ScriptBlock = new(@"(?is)<script\b.*?(?:</script\s*>|$)", RegexOptions.Compiled);
    private static readonly Regex Handler = new(@"(?i)\son[a-z]+\s*=\s*(""[^""]*""|'[^']*'|[^\s>]+)", RegexOptions.Compiled);
    private static readonly Regex ImgTag = new(@"(?is)<img\b[^>]*>", RegexOptions.Compiled);
    private static readonly Regex FrameTag = new(@"(?is)<(iframe|embed|object|video|audio)\b[^>]*>(?:.*?</\1\s*>)?", RegexOptions.Compiled);
    private static readonly Regex ActionRx = new(@"[?;&]action=([^;&#]*)", RegexOptions.Compiled);
    private static readonly Regex MsgParam = new(@"[?;&]msg=(\d+)", RegexOptions.Compiled);
    private static readonly Regex ReservedNameRx = new(@"^(CON|PRN|AUX|NUL|COM[0-9]|LPT[0-9])$", RegexOptions.IgnoreCase | RegexOptions.Compiled);
    private static readonly Regex CutPlaceholderRx = new(@"<!--paperwasp-cut-(\d+)-->", RegexOptions.Compiled);
    private static readonly Regex AltAttrRx = new(@"alt=""([^""]*)""", RegexOptions.Compiled);
    private static readonly HashSet<char> InvalidFileChars = Path.GetInvalidFileNameChars().Concat(['<', '>', ':', '"', '/', '\\', '|', '?', '*']).ToHashSet();

    /// <summary>Actions whose links are removed from mirrored pages (they act on the account or the session).</summary>
    private static readonly HashSet<string> DropActions = new(StringComparer.OrdinalIgnoreCase)
    {
        "logout", "markasread", "notify", "notifytopic", "notifyboard", "post", "post2", "quotefast", "reporttm", "pm", "helpadmin",
        "unread", "unreadreplies", "quickmod", "quickmod2", "lock", "sticky", "removetopic2", "deletemsg", "movetopic", "movetopic2",
        "splittopics", "mergetopics", "printpage", "like", "likes", "emailuser", "sendtopic", ".xml", "jsoption", "keepalive", "dlattach",
        "restoretopic", "trackip", "moderate", "admin", "theme", "who", "verificationcode",
    };

    private static readonly string[] Remove =
    [
        "script", "noscript", "#top_info", "#search_form", "#nojs_logout", ".buttonlist", ".mobile_buttons", "#mobile_action", "ul.quickbuttons",
        "[id$='_quick_mod']", "#moderationbuttons", "#display_jump_to", "#message_index_jump_to", "#quick_edit_body_container",
        ".quickModifyMargin", "#quickreply", "#quickreplybox", "#error_box", ".inline_mod_check", "input", "select", "button", "textarea",
        "a[href*='prev_next']", "link:not([rel='stylesheet'])", "meta[http-equiv]",
    ];

    // ---- what the mirror holds --------------------------------------------------------------------------

    /// <summary>The newest class-1 copy of every board index, listing page and topic page.</summary>
    public List<MirrorPage> Pages()
    {
        var latest = new Dictionary<(string, long?, long), MirrorPage>();
        foreach (var s in raw.Iterate(kinds: ["board_index", "board", "topic"], classes: ["valid"]))
        {
            if (s.Status != 200 || s.MemberId != cfg.Forum.MemberId) continue;
            var key = (s.Kind, s.Kind == "board_index" ? null : s.ReqId, s.Kind == "board_index" ? 0 : s.ReqStart ?? 0);
            latest[key] = new MirrorPage(s.Kind, key.Item2, key.Item3, s.Id, s.FetchedAt);
        }
        return latest.Values.OrderBy(p => p.LocalPath, StringComparer.Ordinal).ToList();
    }

    public static HashSet<long> KnownAttachments(SqliteConnection archive)
    {
        var set = new HashSet<long>();
        using var cmd = archive.Cmd("SELECT attach_id FROM attachments");
        using var r = cmd.ExecuteReader();
        while (r.Read()) set.Add(r.GetInt64(0));
        return set;
    }

    /// <summary>A Windows-safe file name (no reserved names or characters, bounded length).</summary>
    public static string SafeName(string name)
    {
        var s = new string(name.Select(ch => ch < 32 || InvalidFileChars.Contains(ch) ? '_' : ch).ToArray()).Trim().TrimEnd('.');
        if (s.Length == 0) s = "file";
        var stem = Path.GetFileNameWithoutExtension(s);
        if (ReservedNameRx.IsMatch(stem)) s = "_" + s;
        if (s.Length > 100)
        {
            var ext = Path.GetExtension(s);
            s = s[..(100 - Math.Min(ext.Length, 20))] + (ext.Length <= 20 ? ext : "");
        }
        return s;
    }

    /// <summary>
    /// Scans the stored pages (no request) for the files they use and records them in mirror.sqlite, with the attachments
    /// known from the archive and the extra paths and URLs. Avatars already in the raw store are copied out. Returns pages scanned.
    /// When <paramref name="incremental"/> is true, pages whose raw_id is already recorded in mirror.sqlite are skipped.
    /// </summary>
    public int Scan(IReadOnlyList<MirrorPage> pages, bool attachments, Action<int>? progress = null, bool incremental = false)
    {
        var existing = incremental ? store.PageRawIds() : null;
        var avatars = new Dictionary<string, StoredResponse>(StringComparer.Ordinal);
        foreach (var s in raw.Iterate(kinds: ["avatar"], classes: ["valid"]))
            if (s.Status == 200 && s.BodySha256 is not null && (s.ReqUrl ?? s.Url) is { } u) avatars[u] = s;
        var n = 0;
        store.Connection.Tx(() =>
        {
            foreach (var p in pages)
            {
                if (existing is not null && existing.TryGetValue(p.LocalPath, out var seenRaw) && seenRaw == p.RawId) continue;
                var text = raw.Text(raw.Get(p.RawId)!);
                foreach (Match m in AttrRx.Matches(text))
                {
                    var v = System.Net.WebUtility.HtmlDecode(m.Groups[2].Value[1..^1]);
                    if (allow.Normalise(v) is not { } url) continue;
                    var kind = KindOf(url);
                    if (kind == "js") continue; // scripts aren't kept in the mirror
                    store.Want(url, kind, allow.LocalPath(url), p.LocalPath);
                }
                if (++n % 1000 == 0) progress?.Invoke(n);
            }
            foreach (var path in cfg.Mirror.ExtraPaths)
                if (allow.Normalise(allow.Urls.Origin + path) is { } u) store.Want(u, KindOf(u), allow.LocalPath(u), "extra_paths");
            if (attachments)
                using (var cmd = archive.Cmd("SELECT attach_id, name FROM attachments ORDER BY attach_id"))
                using (var r = cmd.ExecuteReader())
                    while (r.Read())
                    {
                        var id = r.GetInt64(0);
                        store.Want(allow.AttachmentUrl(id), "attachment", $"attachments/{id}/{SafeName(r.GetString(1))}", "attachment of a post");
                    }
            // avatars already fetched by the members step: copied out, never requested again
            foreach (var a in store.Assets("kind = 'avatar' AND status = 'pending'"))
                if (avatars.TryGetValue(a.Url, out var s))
                {
                    var dest = Path.Combine(store.Dir, a.LocalPath);
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    File.WriteAllBytes(dest, raw.Body(s));
                    store.Set(a.Url, "copied", s.BodyLen, s.BodySha256, s.Header("content-type"), $"from raw {s.Id}");
                }
        });
        return n;
    }

    public string KindOf(string url)
    {
        var path = new Uri(url).AbsolutePath;
        if (path.EndsWith(".js", StringComparison.OrdinalIgnoreCase)) return "js";
        if (path.EndsWith(".css", StringComparison.OrdinalIgnoreCase)) return "css";
        if (!allow.OnForum(url)) return "extra";
        var fp = allow.Urls.ForumPath;
        if (path.StartsWith(fp + "Smileys/", StringComparison.Ordinal)) return "smiley";
        if (path.StartsWith(fp + "avatars/", StringComparison.Ordinal) || path.StartsWith(fp + "custom_avatar/", StringComparison.Ordinal)) return "avatar";
        return "theme";
    }

    /// <summary>Files a downloaded stylesheet uses (fonts, images, imports), recorded as wanted. Returns how many are new.</summary>
    public int ScanCss()
    {
        var before = store.Assets("status = 'pending'").Count;
        foreach (var css in store.Assets("kind = 'css' AND status = 'ok'"))
        {
            var path = Path.Combine(store.Dir, css.LocalPath);
            if (!File.Exists(path)) continue;
            foreach (Match m in CssUrl.Matches(File.ReadAllText(path)))
            {
                var v = m.Groups.Values.Skip(1).FirstOrDefault(g => g.Success && g.Value.Length > 0)?.Value;
                if (v is null || allow.Normalise(v, css.Url) is not { } u || KindOf(u) == "js") continue;
                store.Want(u, KindOf(u), allow.LocalPath(u), css.LocalPath);
            }
        }
        return store.Assets("status = 'pending'").Count - before;
    }

    // ---- rewriting --------------------------------------------------------------------------------------

    private Dictionary<string, string>? _local;
    private Dictionary<long, string>? _attach;
    private HashSet<string>? _pages;
    private Dictionary<long, (long Topic, long Start)>? _msgs;

    private void LoadMaps(IReadOnlyList<MirrorPage> pages)
    {
        _local = store.Local();
        _attach = [];
        foreach (var a in store.Assets("kind = 'attachment' AND status = 'ok'"))
            if (allow.AttachmentId(a.Url) is { } id) _attach[id] = a.LocalPath;
        _pages = pages.Select(p => p.LocalPath).ToHashSet(StringComparer.Ordinal);
        _msgs = [];
        var pp = cfg.Forum.PostsPerPage;
        using var cmd = archive.Cmd("SELECT msg_id, topic_id, position FROM posts WHERE position IS NOT NULL");
        using var r = cmd.ExecuteReader();
        while (r.Read()) _msgs[r.GetInt64(0)] = (r.GetInt64(1), r.GetInt64(2) / pp * pp);
    }

    private static string Rel(string fromPage, string target)
    {
        var depth = fromPage.Count(ch => ch == '/');
        var escaped = string.Join('/', target.Split('/').Select(Uri.EscapeDataString));
        return string.Concat(Enumerable.Repeat("../", depth)) + escaped;
    }

    private static string Fragment(string url) => url.IndexOf('#') is var i and >= 0 ? url[i..] : "";

    /// <summary>The href or src to write for a URL found on a page at <paramref name="page"/>; null drops the attribute's element link.</summary>
    public string? Map(string url, string page)
    {
        var u = System.Net.WebUtility.HtmlDecode(url.Trim());
        if (u.Length == 0 || u.StartsWith('#')) return u;
        if (u.StartsWith("javascript:", StringComparison.OrdinalIgnoreCase)) return null;
        if (!allow.OnForum(u)) return u; // other sites: left as links (images are handled by the caller)
        if (u.Contains("[REDACTED]", StringComparison.Ordinal)) return null; // carried the session
        var action = ActionRx.Match(u);
        if (allow.AttachmentId(u) is { } att) return _attach!.TryGetValue(att, out var ap) ? Rel(page, ap) : Canonical(u);
        if (action.Success && DropActions.Contains(action.Groups[1].Value)) return null;
        if (allow.Normalise(u) is { } file) return _local!.TryGetValue(file, out var lp) ? Rel(page, lp) : Canonical(u);
        var frag = Fragment(u);
        if (MsgParam.Match(u) is { Success: true } mm && !action.Success) return MsgPage(long.Parse(mm.Groups[1].Value, CultureInfo.InvariantCulture), page, u);
        if (Links.Topic(u) is { } t)
        {
            if (t.Msg is { } m) return MsgPage(m, page, u);
            var p = $"topics/{t.TopicId}-{t.Start ?? 0}.html";
            return _pages!.Contains(p) ? Rel(page, p) + frag : Canonical(u);
        }
        if (Links.Board(u) is { } b && !action.Success)
        {
            var p = $"boards/{b.Id}-{b.Start}.html";
            return _pages!.Contains(p) ? Rel(page, p) + frag : Canonical(u);
        }
        var noFrag = frag.Length > 0 ? u[..u.IndexOf('#')] : u;
        if (Canonical(noFrag) is var c && (c == allow.Urls.Base || c == allow.Urls.Base + "?" || c == allow.Urls.Origin + allow.Urls.ForumPath))
            return _pages!.Contains("index.html") ? Rel(page, "index.html") + frag : u;
        return Canonical(u); // profiles, member list, search, help...: live links to the forum
    }

    private string MsgPage(long msg, string page, string original)
    {
        if (_msgs!.TryGetValue(msg, out var at) && _pages!.Contains($"topics/{at.Topic}-{at.Start}.html"))
            return Rel(page, $"topics/{at.Topic}-{at.Start}.html") + $"#msg{msg}";
        return Canonical(original);
    }

    /// <summary>A forum URL as https://www. (the form the forum serves).</summary>
    private string Canonical(string u) => allow.OnForum(u) && Uri.TryCreate(u, UriKind.Absolute, out var x)
        ? allow.Urls.Origin + x.PathAndQuery + x.Fragment
        : u;

    /// <summary>Post bodies and signatures cut out by counting div tags (Py-D43), leaving placeholders.</summary>
    private static string CutBodies(string text, List<string> bodies)
    {
        var sb = new StringBuilder(text.Length);
        var pos = 0;
        foreach (Match m in UserDiv.Matches(text))
        {
            if (m.Index < pos) continue;
            int close;
            try { close = TopicStructure.MatchingClose(text, m.Index + m.Length); }
            catch (UnexpectedStructure) { continue; }
            sb.Append(text, pos, m.Index + m.Length - pos);
            sb.Append($"<!--paperwasp-cut-{bodies.Count}-->");
            bodies.Add(text[(m.Index + m.Length)..close]);
            pos = close;
        }
        sb.Append(text, pos, text.Length - pos);
        return sb.ToString();
    }

    private string LinkFor(string url, string label) =>
        $"<a href=\"{System.Net.WebUtility.HtmlEncode(url)}\" class=\"paperwasp-ext\" rel=\"noopener noreferrer\">[{label}: {System.Net.WebUtility.HtmlEncode(url.Length > 80 ? url[..77] + "..." : url)}]</a>";

    /// <summary>A post body or signature: scripts and event handlers out, images either local or links, links rewritten.</summary>
    private string Body(string html, string page)
    {
        html = ScriptBlock.Replace(html, "");
        html = FrameTag.Replace(html, m =>
        {
            var src = AttrRx.Matches(m.Value).Select(a => a.Groups[2].Value[1..^1]).FirstOrDefault() ?? "";
            return LinkFor(System.Net.WebUtility.HtmlDecode(src), "embedded");
        });
        html = ImgTag.Replace(html, m =>
        {
            var tag = m.Value;
            var src = AttrRx.Matches(tag).Where(a => a.Groups[1].Value.Equals("src", StringComparison.OrdinalIgnoreCase))
                .Select(a => System.Net.WebUtility.HtmlDecode(a.Groups[2].Value[1..^1])).FirstOrDefault() ?? "";
            src = BodyParser.Unproxy(src);
            if (Local(src, page) is { } local) return AttrRx.Replace(Handler.Replace(tag, ""), a =>
                a.Groups[1].Value.Equals("src", StringComparison.OrdinalIgnoreCase) ? $"src=\"{System.Net.WebUtility.HtmlEncode(local)}\"" : a.Value);
            if (tag.Contains("smiley", StringComparison.Ordinal) && AltAttrRx.Match(tag) is { Success: true } alt) return alt.Groups[1].Value;
            return LinkFor(src, "image");
        });
        html = Handler.Replace(html, "");
        return AttrRx.Replace(html, a =>
        {
            if (!a.Groups[1].Value.Equals("href", StringComparison.OrdinalIgnoreCase)) return a.Value;
            var mapped = Map(a.Groups[2].Value[1..^1], page);
            return mapped is null ? "" : $"href=\"{System.Net.WebUtility.HtmlEncode(mapped)}\"";
        });
    }

    /// <summary>The relative path of a file in the mirror for an image URL, or null.</summary>
    private string? Local(string src, string page)
    {
        if (allow.AttachmentId(src) is { } id) return _attach!.TryGetValue(id, out var ap) ? Rel(page, ap) : null;
        return allow.Normalise(src) is { } u && _local!.TryGetValue(u, out var lp) ? Rel(page, lp) : null;
    }

    public string Rewrite(string text, MirrorPage p, string madeAt)
    {
        var page = p.LocalPath;
        var bodies = new List<string>();
        var doc = Html.Parse(CutBodies(text, bodies));
        foreach (var sel in Remove)
            foreach (var e in doc.QuerySelectorAll(sel).ToList()) e.Remove();
        foreach (var a in doc.QuerySelectorAll("a[href]").ToList())
        {
            var mapped = Map(a.GetAttribute("href")!, page);
            if (mapped is not null) { a.SetAttribute("href", mapped); continue; }
            if (a.ParentElement is { LocalName: "li" } li && li.Children.Length == 1) li.Remove();
            else a.Remove();
        }
        foreach (var l in doc.QuerySelectorAll("link[href]").ToList())
            if (Local(l.GetAttribute("href")!, page) is { } css) l.SetAttribute("href", css);
            else l.Remove();
        foreach (var img in doc.QuerySelectorAll("img").ToList())
        {
            img.RemoveAttribute("srcset");
            var src = BodyParser.Unproxy(img.GetAttribute("src") ?? "");
            if (Local(src, page) is { } local) { img.SetAttribute("src", local); continue; }
            var a = doc.CreateElement("a");
            a.SetAttribute("href", src);
            a.ClassList.Add("paperwasp-ext");
            a.TextContent = img.GetAttribute("alt") is { Length: > 0 } alt ? $"[image: {alt}]" : "[image]";
            img.Replace(a);
        }
        foreach (var e in doc.QuerySelectorAll("*").ToList())
            foreach (var attr in e.Attributes.Where(x => x.Name.StartsWith("on", StringComparison.OrdinalIgnoreCase)).Select(x => x.Name).ToList())
                e.RemoveAttribute(attr);
        foreach (var st in doc.QuerySelectorAll("style").ToList()) st.TextContent = Css(st.TextContent, page);
        if (doc.Body is { } body)
        {
            var note = doc.CreateElement("div");
            note.SetAttribute("style", "padding:4px 8px;font:12px sans-serif;background:#ffe;border-bottom:1px solid #cc9;color:#333");
            note.TextContent = $"Offline copy made by Paperwasp on {madeAt} from the page as fetched {p.FetchedAt}. Links to profiles, the member list and search go to the forum.";
            body.Prepend(note);
        }
        var html = "<!DOCTYPE html>\n" + doc.DocumentElement.OuterHtml;
        return CutPlaceholderRx.Replace(html, m => Body(bodies[int.Parse(m.Groups[1].Value, CultureInfo.InvariantCulture)], page));
    }

    /// <summary>A stylesheet with url()s pointing at files in the mirror (relative to <paramref name="at"/>), others emptied.</summary>
    public string Css(string css, string at, string? cssUrl = null) => CssUrl.Replace(css, m =>
    {
        var v = m.Groups.Values.Skip(1).FirstOrDefault(g => g.Success && g.Value.Length > 0)?.Value;
        if (v is null || v.StartsWith("data:", StringComparison.OrdinalIgnoreCase) || v.StartsWith('#')) return m.Value;
        var isImport = m.Value.StartsWith('@');
        var local = allow.Normalise(v, cssUrl ?? allow.Urls.Base) is { } u && _local!.TryGetValue(u, out var lp) ? Rel(at, lp) : null;
        if (isImport) return local is null ? "" : $"@import \"{local}\"";
        return local is null ? "url(\"data:,\")" : $"url(\"{local}\")";
    });

    /// <summary>
    /// Writes pages and rewrites every downloaded stylesheet. When <paramref name="onlyChanged"/> is true, pages whose
    /// recorded raw_id already matches and whose file exists on disk are skipped (fast incremental catch-up during crawl).
    /// Returns (pages written, unchanged/skipped).
    /// </summary>
    public (int Written, int Same) WriteAll(IReadOnlyList<MirrorPage> pages, string madeAt, Action<int>? progress = null, bool onlyChanged = false)
    {
        LoadMaps(pages);
        var existing = onlyChanged ? store.PageRawIds() : null;
        foreach (var css in store.Assets("kind = 'css' AND status = 'ok'"))
        {
            var path = Path.Combine(store.Dir, css.LocalPath);
            var orig = path + ".orig";
            if (!File.Exists(orig) && File.Exists(path)) File.Copy(path, orig);
            if (File.Exists(orig)) File.WriteAllText(path, Css(File.ReadAllText(orig), css.LocalPath, css.Url));
        }
        int written = 0, same = 0, n = 0;
        foreach (var chunk in pages.Chunk(500))
        {
            store.Connection.Tx(() =>
            {
                foreach (var p in chunk)
                {
                    var dest = Path.Combine(store.Dir, p.LocalPath.Replace('/', Path.DirectorySeparatorChar));
                    if (existing is not null && existing.TryGetValue(p.LocalPath, out var seenRaw) && seenRaw == p.RawId && File.Exists(dest))
                    {
                        same++;
                        if (++n % 1000 == 0) progress?.Invoke(n);
                        continue;
                    }
                    var html = Rewrite(raw.Text(raw.Get(p.RawId)!), p, madeAt);
                    Directory.CreateDirectory(Path.GetDirectoryName(dest)!);
                    if (File.Exists(dest) && File.ReadAllText(dest) == html)
                    {
                        same++;
                        store.Page(p.LocalPath, p.Kind, p.Id, p.Start, p.RawId, p.FetchedAt);
                    }
                    else
                    {
                        File.WriteAllText(dest, html);
                        written++;
                        store.Page(p.LocalPath, p.Kind, p.Id, p.Start, p.RawId, p.FetchedAt);
                    }
                    if (++n % 1000 == 0) progress?.Invoke(n);
                }
            });
        }
        return (written, same);
    }
}
