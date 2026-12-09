using System.Globalization;
using System.Net;
using System.Text;
using Microsoft.Data.Sqlite;
using Paperwasp.Storage;

namespace Paperwasp.App;

/// <summary>Small HTML helpers: everything from the archive passes through E() unless it went through the sanitizer.</summary>
internal static class H
{
    public static string E(string? s) => WebUtility.HtmlEncode(s ?? "");
    public static string U(string? s) => Uri.EscapeDataString(s ?? "");
    public static string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);

    /// <summary>A stored UTC time shown in this computer's time zone (the UTC value in the tooltip).</summary>
    public static string When(string? utc)
    {
        if (utc is null || !DateTimeOffset.TryParse(utc, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var t)) return E(utc ?? "");
        var local = TimeZoneInfo.ConvertTime(t, TimeZoneInfo.Local);
        return $"<time datetime=\"{E(utc)}\" title=\"{E(utc)}\">{local.ToString("d MMM yyyy, HH:mm", CultureInfo.InvariantCulture)}</time>";
    }

    public static string Day(string? utc) => utc is { Length: >= 10 } ? utc[..10] : "";

    public static string Pager(string baseUrl, int page, long pages)
    {
        if (pages <= 1) return "";
        var sep = baseUrl.Contains('?') ? "&" : "?";
        var sb = new StringBuilder("<nav class=\"pager\">Pages: ");
        var shown = new SortedSet<long> { 1, pages };
        for (long p = Math.Max(1, page - 3); p <= Math.Min(pages, page + 3); p++) shown.Add(p);
        long last = 0;
        foreach (var p in shown)
        {
            if (p > last + 1) sb.Append("<span class=\"gap\">…</span> ");
            sb.Append(p == page ? $"<strong>{p}</strong> " : $"<a href=\"{E(baseUrl + sep + "page=" + p)}\">{p}</a> ");
            last = p;
        }
        return sb.Append("</nav>").ToString();
    }

    public static long Pages(long items, int per) => Math.Max(1, (items + per - 1) / per);

    public static string MissingBadge(string? status) => status switch
    {
        "suspected" => "<span class=\"badge warn\" title=\"Not seen on the forum at the last check; checked again at the next sync\">possibly deleted or hidden</span>",
        "confirmed" => "<span class=\"badge gone\" title=\"Gone from the forum, confirmed by a second check\">deleted or hidden from my account</span>",
        _ => "",
    };

    public static List<T> Rows<T>(SqliteConnection c, string sql, Func<SqliteDataReader, T> f, params (string, object?)[] args)
    {
        var list = new List<T>();
        using var cmd = c.Cmd(sql, args);
        using var r = cmd.ExecuteReader();
        while (r.Read()) list.Add(f(r));
        return list;
    }
}

/// <summary>A rendered page: its title and body, or a redirect, or "not found".</summary>
public sealed record PageResult(string Title, string Body, string? Redirect = null, bool NotFound = false)
{
    public static PageResult Missing(string what) => new("Not in the archive", $"<h1>Not in the archive</h1><p>{H.E(what)} isn't in the archive.</p>", NotFound: true);
    public static PageResult To(string url) => new("", "", url);
}

/// <summary>
/// The reader's pages (brief §10), built from the archive opened read-only. Forum-style browsing (categories → boards →
/// topics → posts), members, each post's versions and missing status, full-text search.
/// </summary>
public sealed class Pages(SqliteConnection c, BodyRenderer body)
{
    public const int PostsPerPage = 50;
    public const int TopicsPerPage = 50;

    private static string Crumbs(params (string? Url, string Text)[] parts) =>
        "<nav class=\"crumbs\">" + string.Join(" › ", parts.Select(p => p.Url is null ? H.E(p.Text) : $"<a href=\"{H.E(p.Url)}\">{H.E(p.Text)}</a>")) + "</nav>";

    private (long? Category, long? Parent, string Name)? BoardRow(long id)
    {
        using var cmd = c.Cmd("SELECT category_id, parent_id, name FROM boards WHERE id = $b", ("$b", id));
        using var r = cmd.ExecuteReader();
        return r.Read() ? (r.NullableLong(0), r.NullableLong(1), r.GetString(2)) : null;
    }

    private List<(string? Url, string Text)> BoardTrail(long id)
    {
        var trail = new List<(string?, string)>();
        for (long? b = id; b is { } x && BoardRow(x) is { } row; b = row.Parent) trail.Insert(0, ($"/board/{x}", row.Name));
        trail.Insert(0, ("/", "Boards"));
        return trail;
    }

    /// <summary>Every board id at or under these boards (children included).</summary>
    public HashSet<long> WithChildren(long board)
    {
        var set = new HashSet<long> { board };
        foreach (var k in H.Rows(c, "SELECT id FROM boards WHERE parent_id = $b", r => r.GetInt64(0), ("$b", board))) set.UnionWith(WithChildren(k));
        return set;
    }

    // ---- home -------------------------------------------------------------------------------------------

    public PageResult Home()
    {
        var topics = H.Rows(c, "SELECT board_id, count(*) FROM topics GROUP BY board_id", r => (r.GetInt64(0), r.GetInt64(1))).ToDictionary(x => x.Item1, x => x.Item2);
        var posts = H.Rows(c, "SELECT board_id, count(*), max(posted_utc) FROM posts WHERE board_id IS NOT NULL GROUP BY board_id",
            r => (r.GetInt64(0), r.GetInt64(1), r.NullableString(2))).ToDictionary(x => x.Item1, x => (x.Item2, x.Item3));
        var boards = H.Rows(c, """
            SELECT b.id, b.category_id, b.parent_id, b.name, b.description_html, b.is_redirect, b.missing_status FROM boards b
            ORDER BY coalesce(b.display_order, 999999), b.id
            """, r => (Id: r.GetInt64(0), Cat: r.NullableLong(1), Parent: r.NullableLong(2), Name: r.GetString(3), Desc: r.NullableString(4),
            Redirect: r.GetInt64(5) != 0, Missing: r.NullableString(6)));
        var sb = new StringBuilder("<h1>Boards</h1>");
        foreach (var (cat, name) in H.Rows(c, "SELECT id, name FROM categories ORDER BY coalesce(display_order, 999999), id", r => (r.GetInt64(0), r.GetString(1))))
        {
            sb.Append($"<section class=\"category\"><h2>{H.E(name)}</h2><table class=\"list\"><thead><tr><th>Board</th><th class=\"num\">Topics</th><th class=\"num\">Posts</th><th>Newest post</th></tr></thead><tbody>");
            foreach (var b in boards.Where(b => b.Cat == cat && b.Parent is null))
            {
                if (b.Redirect) continue; // a link elsewhere, never archived
                var kids = boards.Where(k => k.Parent == b.Id && !k.Redirect).ToList();
                var p = posts.GetValueOrDefault(b.Id);
                sb.Append($"<tr><td><a class=\"title\" href=\"/board/{b.Id}\">{H.E(b.Name)}</a> {H.MissingBadge(b.Missing)}<div class=\"desc\">{body.Render(b.Desc)}</div>");
                if (kids.Count > 0)
                    sb.Append("<div class=\"children\">Child boards: " + string.Join(", ", kids.Select(k => $"<a href=\"/board/{k.Id}\">{H.E(k.Name)}</a>")) + "</div>");
                sb.Append($"</td><td class=\"num\">{H.N(topics.GetValueOrDefault(b.Id))}</td><td class=\"num\">{H.N(p.Item1)}</td><td>{H.When(p.Item2)}</td></tr>");
            }
            sb.Append("</tbody></table></section>");
        }
        sb.Append("<section><h2>Newest posts in the archive</h2>");
        sb.Append(PostList(H.Rows(c, """
            SELECT p.msg_id FROM posts p ORDER BY p.posted_utc DESC, p.msg_id DESC LIMIT 15
            """, r => r.GetInt64(0))));
        sb.Append("</section>");
        return new PageResult("Boards", sb.ToString());
    }

    /// <summary>Short rows (subject, topic, author, time) for a list of msgs (batched into one query).</summary>
    private string PostList(IReadOnlyList<long> msgs)
    {
        if (msgs.Count == 0) return "<p class=\"muted\">None.</p>";
        var rows = new Dictionary<long, string>(msgs.Count);
        using (var cmd = c.Cmd($"""
            SELECT p.msg_id, v.subject, t.subject, p.topic_id, p.author_id, p.author_name, p.posted_utc, p.missing_status
            FROM posts p JOIN post_versions v ON v.msg_id = p.msg_id AND v.version = p.version LEFT JOIN topics t ON t.id = p.topic_id
            WHERE p.msg_id IN ({string.Join(",", msgs)})
            """))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var m = r.GetInt64(0);
                rows[m] = $"<tr><td><a href=\"/post/{m}\">{H.E(r.GetString(1))}</a> {H.MissingBadge(r.NullableString(7))}" +
                          $"<div class=\"desc\">in <a href=\"/topic/{r.GetInt64(3)}\">{H.E(r.NullableString(2) ?? "topic " + r.GetInt64(3))}</a></div></td>" +
                          $"<td>{Author(r.NullableLong(4), r.GetString(5))}</td><td>{H.When(r.GetString(6))}</td></tr>";
            }
        var sb = new StringBuilder("<table class=\"list\"><tbody>");
        foreach (var m in msgs) if (rows.TryGetValue(m, out var row)) sb.Append(row);
        return sb.Append("</tbody></table>").ToString();
    }

    private static string Author(long? id, string name) => id is { } m ? $"<a href=\"/member/{m}\">{H.E(name)}</a>" : $"{H.E(name)} <span class=\"muted\">(guest)</span>";

    // ---- board ------------------------------------------------------------------------------------------

    public PageResult Board(long id, int page)
    {
        string name;
        string? desc, missing;
        using (var cmd = c.Cmd("SELECT name, description_html, missing_status FROM boards WHERE id = $b", ("$b", id)))
        using (var r = cmd.ExecuteReader())
        {
            if (!r.Read()) return PageResult.Missing($"Board {id}");
            name = r.GetString(0); desc = r.NullableString(1); missing = r.NullableString(2);
        }
        var total = c.Long("SELECT count(*) FROM topics WHERE board_id = $b", ("$b", id));
        var pages = H.Pages(total, TopicsPerPage);
        page = (int)Math.Clamp(page, 1, pages);
        var sb = new StringBuilder(Crumbs([.. BoardTrail(id)]));
        sb.Append($"<h1>{H.E(name)} {H.MissingBadge(missing)}</h1><div class=\"desc\">{body.Render(desc)}</div>");
        var kids = H.Rows(c, "SELECT id, name FROM boards WHERE parent_id = $b AND is_redirect = 0 ORDER BY coalesce(display_order, 999999), id",
            r => (r.GetInt64(0), r.GetString(1)), ("$b", id));
        if (kids.Count > 0) sb.Append("<p class=\"children\">Child boards: " + string.Join(", ", kids.Select(k => $"<a href=\"/board/{k.Item1}\">{H.E(k.Item2)}</a>")) + "</p>");
        sb.Append($"<form class=\"inline\" action=\"/search\" method=\"get\"><input type=\"hidden\" name=\"board\" value=\"{id}\"><input name=\"q\" placeholder=\"Search this board\"> <button>Search</button></form>");
        var pager = H.Pager($"/board/{id}", page, pages);
        sb.Append(pager);
        sb.Append("<table class=\"list\"><thead><tr><th>Topic</th><th>Started by</th><th class=\"num\">Replies</th><th class=\"num\">Views</th><th>Last post</th></tr></thead><tbody>");
        using (var cmd = c.Cmd("""
            SELECT t.id, t.subject, t.starter_id, t.starter_name, t.replies, t.views, t.is_sticky, t.is_locked, t.has_poll, t.is_moved, t.missing_status,
                (SELECT max(p.posted_utc) FROM posts p WHERE p.topic_id = t.id), (SELECT count(*) FROM posts p WHERE p.topic_id = t.id)
            FROM topics t WHERE t.board_id = $b
            ORDER BY coalesce(t.is_sticky, 0) DESC, coalesce(t.last_msg_id, 0) DESC, t.id DESC LIMIT $n OFFSET $o
            """, ("$b", id), ("$n", TopicsPerPage), ("$o", (long)(page - 1) * TopicsPerPage)))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var flags = string.Concat(
                    r.NullableLong(6) == 1 ? "<span class=\"badge\">sticky</span> " : "",
                    r.NullableLong(7) == 1 ? "<span class=\"badge\">locked</span> " : "",
                    r.NullableLong(8) == 1 ? "<span class=\"badge\">poll</span> " : "",
                    r.NullableLong(9) == 1 ? "<span class=\"badge\">moved</span> " : "");
                var archived = r.GetInt64(12);
                sb.Append($"<tr><td>{flags}<a class=\"title\" href=\"/topic/{r.GetInt64(0)}\">{H.E(r.GetString(1))}</a> {H.MissingBadge(r.NullableString(10))}" +
                          (archived == 0 ? " <span class=\"muted\">(posts not archived yet)</span>" : "") + "</td>" +
                          $"<td>{(r.NullableString(3) is { } sn ? Author(r.NullableLong(2), sn) : "")}</td>" +
                          $"<td class=\"num\">{(r.NullableLong(4) is { } rep ? H.N(rep) : "")}</td><td class=\"num\">{(r.NullableLong(5) is { } v ? H.N(v) : "")}</td>" +
                          $"<td>{H.When(r.NullableString(11))}</td></tr>");
            }
        sb.Append("</tbody></table>").Append(pager);
        return new PageResult(name, sb.ToString());
    }

    // ---- topic ------------------------------------------------------------------------------------------

    /// <summary>The page of a topic holding a msg, by msg order (SMF's order).</summary>
    public PageResult Post(long msg)
    {
        if (c.Scalar("SELECT topic_id FROM posts WHERE msg_id = $m", ("$m", msg)) is not long topic) return PageResult.Missing($"Post {msg}");
        var before = c.Long("SELECT count(*) FROM posts WHERE topic_id = $t AND msg_id < $m", ("$t", topic), ("$m", msg));
        var page = before / PostsPerPage + 1;
        return PageResult.To($"/topic/{topic}{(page > 1 ? $"?page={page}" : "")}#msg{msg}");
    }

    public PageResult Topic(long id, int page)
    {
        long boardId;
        string subject;
        string? missing;
        long? replies, views;
        using (var cmd = c.Cmd("SELECT board_id, subject, missing_status, replies, views FROM topics WHERE id = $t", ("$t", id)))
        using (var r = cmd.ExecuteReader())
        {
            if (!r.Read()) return PageResult.Missing($"Topic {id}");
            boardId = r.GetInt64(0); subject = r.GetString(1); missing = r.NullableString(2); replies = r.NullableLong(3); views = r.NullableLong(4);
        }
        var total = c.Long("SELECT count(*) FROM posts WHERE topic_id = $t", ("$t", id));
        var pages = H.Pages(total, PostsPerPage);
        page = (int)Math.Clamp(page, 1, pages);
        var sb = new StringBuilder(Crumbs([.. BoardTrail(boardId), (null, subject)]));
        sb.Append($"<h1>{H.E(subject)} {H.MissingBadge(missing)}</h1>");
        sb.Append($"<p class=\"muted\">{H.N(total)} post(s) archived" + (replies is { } rp ? $"; the forum's listing said {H.N(rp + 1)}" : "") +
                  (views is { } vw ? $", {H.N(vw)} views" : "") + $". <a href=\"/search?topic={id}\">Search this topic</a></p>");
        if (total == 0) sb.Append("<p>The posts of this topic aren't archived yet.</p>");
        var pager = H.Pager($"/topic/{id}", page, pages);
        sb.Append(pager);
        var msgs = H.Rows(c, "SELECT msg_id FROM posts WHERE topic_id = $t ORDER BY msg_id LIMIT $n OFFSET $o", r => r.GetInt64(0),
            ("$t", id), ("$n", PostsPerPage), ("$o", (long)(page - 1) * PostsPerPage));
        sb.Append(PostBlocks(msgs, (long)(page - 1) * PostsPerPage));
        sb.Append(pager);
        return new PageResult(subject, sb.ToString());
    }

    private sealed record PostRow(long MsgId, long? AuthorId, string AuthorName, string PostedUtc, long Version, string? Missing,
        bool Approved, string? SigHash, string Subject, string BodyHtml, string? EditBy, string? EditReason, string? EditText);

    /// <summary>Renders a page of posts in 4 batched queries instead of ~150 per-post queries.</summary>
    private string PostBlocks(IReadOnlyList<long> msgs, long startIndex)
    {
        if (msgs.Count == 0) return "";
        var inMsgs = string.Join(",", msgs);
        var posts = new Dictionary<long, PostRow>(msgs.Count);
        var authorIds = new HashSet<long>();
        var sigAuthors = new HashSet<long>();
        using (var cmd = c.Cmd($"""
            SELECT p.msg_id, p.author_id, p.author_name, p.posted_utc, p.version, p.missing_status, p.approved, p.signature_hash,
                v.subject, v.body_html, v.edit_by, v.edit_reason, v.edit_text
            FROM posts p JOIN post_versions v ON v.msg_id = p.msg_id AND v.version = p.version
            WHERE p.msg_id IN ({inMsgs})
            """))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var aid = r.NullableLong(1);
                var sh = r.NullableString(7);
                if (aid is { } a) { authorIds.Add(a); if (sh is not null) sigAuthors.Add(a); }
                posts[r.GetInt64(0)] = new PostRow(r.GetInt64(0), aid, r.GetString(2), r.GetString(3), r.GetInt64(4), r.NullableString(5),
                    r.GetInt64(6) != 0, sh, r.GetString(8), r.GetString(9), r.NullableString(10), r.NullableString(11), r.NullableString(12));
            }

        var obs = new Dictionary<long, (string? Title, string? Group)>();
        if (authorIds.Count > 0)
            using (var cmd = c.Cmd($"""
                SELECT o.member_id, o.title, o.group_name FROM member_observations o
                JOIN (SELECT member_id, max(id) AS max_id FROM member_observations WHERE member_id IN ({string.Join(",", authorIds)}) GROUP BY member_id) m
                ON m.max_id = o.id
                """))
            using (var r = cmd.ExecuteReader())
                while (r.Read()) obs[r.GetInt64(0)] = (r.NullableString(1), r.NullableString(2));

        var attachments = new Dictionary<long, List<string>>();
        using (var cmd = c.Cmd($"SELECT msg_id, name, size_text, width, height, count_kind, count FROM attachments WHERE msg_id IN ({inMsgs}) ORDER BY msg_id, attach_id"))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
            {
                var mid = r.GetInt64(0);
                if (!attachments.TryGetValue(mid, out var list)) attachments[mid] = list = [];
                list.Add($"<li>{H.E(r.GetString(1))} <span class=\"muted\">({H.E(r.GetString(2))}" +
                         (r.NullableLong(3) is { } w && r.NullableLong(4) is { } h ? $", {w}×{h}" : "") +
                         (r.NullableString(5) is { } k && r.NullableLong(6) is { } n ? $", {k} {H.N(n)} times" : "") + ")</span></li>");
            }

        var sigs = new Dictionary<(long, string), string>();
        if (sigAuthors.Count > 0)
            using (var cmd = c.Cmd($"SELECT member_id, sig_hash, html FROM signatures WHERE member_id IN ({string.Join(",", sigAuthors)})"))
            using (var r = cmd.ExecuteReader())
                while (r.Read()) sigs[(r.GetInt64(0), r.GetString(1))] = r.GetString(2);

        var sb = new StringBuilder();
        var index = startIndex;
        foreach (var m in msgs)
        {
            if (!posts.TryGetValue(m, out var p)) { index++; continue; }
            sb.Append($"<article class=\"post{(p.Missing is null ? "" : " missing")}\" id=\"msg{m}\"><div class=\"poster\">");
            sb.Append($"<div class=\"name\">{Author(p.AuthorId, p.AuthorName)}</div>");
            if (p.AuthorId is { } aid && obs.TryGetValue(aid, out var o))
            {
                if (o.Group is { Length: > 0 } g) sb.Append($"<div class=\"muted\">{H.E(g)}</div>");
                if (o.Title is { Length: > 0 } title) sb.Append($"<div class=\"muted\">{H.E(title)}</div>");
            }
            sb.Append("</div><div class=\"postbody\"><header>");
            sb.Append($"<a class=\"subject\" href=\"/post/{m}\">{H.E(p.Subject)}</a> <span class=\"muted\">#{index++} · {H.When(p.PostedUtc)}</span> ");
            sb.Append(H.MissingBadge(p.Missing));
            if (!p.Approved) sb.Append(" <span class=\"badge\">awaiting approval</span>");
            if (p.Version > 1) sb.Append($" <a class=\"badge\" href=\"/post/{m}/history\">{p.Version} versions</a>");
            sb.Append("</header>");
            sb.Append($"<div class=\"inner\">{body.Render(p.BodyHtml)}</div>");
            if (attachments.TryGetValue(m, out var att) && att.Count > 0)
                sb.Append($"<div class=\"attachments\">Attachments (file names only; the files aren't archived):<ul>{string.Concat(att)}</ul></div>");
            if (p.EditText is { } et)
                sb.Append($"<div class=\"edited\">Last edit: {H.E(et)}{(p.EditBy is { } eb ? " by " + H.E(eb) : "")}" +
                          (p.EditReason is { Length: > 0 } why ? $" ({H.E(why)})" : "") + "</div>");
            if (p.AuthorId is { } a && p.SigHash is { } sh && sigs.TryGetValue((a, sh), out var sig))
                sb.Append($"<div class=\"signature\">{body.Render(sig)}</div>");
            sb.Append("</div></article>");
        }
        return sb.ToString();
    }

    // ---- history ----------------------------------------------------------------------------------------

    public PageResult History(long m)
    {
        if (c.Scalar("SELECT topic_id FROM posts WHERE msg_id = $m", ("$m", m)) is not long topic) return PageResult.Missing($"Post {m}");
        var sb = new StringBuilder(Crumbs(("/", "Boards"), ($"/topic/{topic}", "Topic"), ($"/post/{m}", $"Post {m}"), (null, "Versions")));
        sb.Append($"<h1>Versions of post {m}</h1>");
        sb.Append("<p class=\"muted\">A new version is kept whenever the post looked different at a later fetch: <em>edit</em> when the edit marker changed, " +
                  "<em>render</em> when only the page around it did (a quote's time shown differently, a theme change).</p>");
        using (var cmd = c.Cmd("""
            SELECT version, change_kind, seen_at, subject, body_html, edit_text, edit_by, edit_reason FROM post_versions WHERE msg_id = $m ORDER BY version DESC
            """, ("$m", m)))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                sb.Append($"<article class=\"post version\"><div class=\"postbody\"><header><strong>Version {r.GetInt64(0)}</strong> " +
                          $"<span class=\"badge\">{H.E(r.GetString(1))}</span> <span class=\"muted\">first seen {H.When(r.GetString(2))}</span>" +
                          (r.NullableString(5) is { } et ? $" <span class=\"muted\">· last edit {H.E(et)}{(r.NullableString(6) is { } eb ? " by " + H.E(eb) : "")}" +
                                                         (r.NullableString(7) is { Length: > 0 } why ? $" ({H.E(why)})" : "") + "</span>" : "") +
                          $"</header><div class=\"subject\">{H.E(r.GetString(3))}</div><div class=\"inner\">{body.Render(r.GetString(4))}</div></div></article>");
        var events = H.Rows(c, "SELECT status, at, note FROM missing_events WHERE kind = 'post' AND key = $m ORDER BY id",
            r => $"<li>{H.When(r.GetString(1))}: {H.E(r.GetString(0))}{(r.NullableString(2) is { } n ? " (" + H.E(n) + ")" : "")}</li>", ("$m", m));
        if (events.Count > 0) sb.Append($"<h2>Missing checks</h2><ul>{string.Concat(events)}</ul>");
        return new PageResult($"Versions of post {m}", sb.ToString());
    }

    // ---- members ----------------------------------------------------------------------------------------

    public PageResult Members(string? q, int page)
    {
        const int per = 100;
        var filter = string.IsNullOrWhiteSpace(q) ? "" : "WHERE m.name LIKE $q ESCAPE '\\'";
        var like = "%" + (q ?? "").Trim().Replace("\\", "\\\\", StringComparison.Ordinal).Replace("%", "\\%", StringComparison.Ordinal).Replace("_", "\\_", StringComparison.Ordinal) + "%";
        var total = c.Long($"SELECT count(*) FROM members m {filter}", ("$q", like));
        var pages = H.Pages(total, per);
        page = (int)Math.Clamp(page, 1, pages);
        var sb = new StringBuilder("<h1>Members</h1>");
        sb.Append($"<form class=\"inline\" action=\"/members\" method=\"get\"><input name=\"q\" value=\"{H.E(q)}\" placeholder=\"Name contains\"> <button>Find</button></form>");
        sb.Append($"<p class=\"muted\">{H.N(total)} member(s){(filter.Length > 0 ? " match" : " known")}; sorted by archived posts.</p>");
        var pager = H.Pager("/members" + (string.IsNullOrWhiteSpace(q) ? "" : "?q=" + H.U(q)), page, pages);
        sb.Append(pager).Append("<table class=\"list\"><thead><tr><th>Name</th><th>Position</th><th class=\"num\">Archived posts</th><th>Registered</th><th>Last post</th></tr></thead><tbody>");
        using (var cmd = c.Cmd($"""
            SELECT m.id, m.name, m.position, m.registered_on, coalesce(s.n, 0), s.last FROM members m
            LEFT JOIN (SELECT author_id, count(*) AS n, max(posted_utc) AS last FROM posts WHERE author_id IS NOT NULL GROUP BY author_id) s ON s.author_id = m.id
            {filter} ORDER BY coalesce(s.n, 0) DESC, m.name COLLATE NOCASE LIMIT $n OFFSET $o
            """, ("$q", like), ("$n", per), ("$o", (long)(page - 1) * per)))
        using (var r = cmd.ExecuteReader())
            while (r.Read())
                sb.Append($"<tr><td><a href=\"/member/{r.GetInt64(0)}\">{H.E(r.GetString(1))}</a></td><td>{H.E(r.NullableString(2))}</td>" +
                          $"<td class=\"num\">{H.N(r.GetInt64(4))}</td><td>{H.E(r.NullableString(3))}</td><td>{H.When(r.NullableString(5))}</td></tr>");
        sb.Append("</tbody></table>").Append(pager);
        return new PageResult("Members", sb.ToString());
    }

    public PageResult Member(long id, int page)
    {
        string name;
        string? position, registered, website;
        using (var cmd = c.Cmd("SELECT name, position, registered_on, website_url FROM members WHERE id = $m", ("$m", id)))
        using (var r = cmd.ExecuteReader())
        {
            if (!r.Read()) return PageResult.Missing($"Member {id}");
            name = r.GetString(0); position = r.NullableString(1); registered = r.NullableString(2); website = r.NullableString(3);
        }
        var sb = new StringBuilder(Crumbs(("/members", "Members"), (null, name)));
        sb.Append($"<h1>{H.E(name)}</h1><dl class=\"facts\">");
        void Fact(string label, string? html) { if (!string.IsNullOrWhiteSpace(html)) sb.Append($"<dt>{H.E(label)}</dt><dd>{html}</dd>"); }
        Fact("Position", H.E(position));
        using (var cmd = c.Cmd("""
            SELECT v.personal_text, v.location, v.registered_text, v.website_url, v.website_title, v.signature_html, v.version, pr.post_count, pr.last_active_text,
                pr.fetched_at
            FROM member_versions v LEFT JOIN member_profiles pr ON pr.member_id = v.member_id
            WHERE v.member_id = $m ORDER BY v.version DESC LIMIT 1
            """, ("$m", id)))
        using (var r = cmd.ExecuteReader())
            if (r.Read())
            {
                Fact("Personal text", H.E(r.NullableString(0)));
                Fact("Location", H.E(r.NullableString(1)));
                Fact("Registered", H.E(r.NullableString(2)));
                website = r.NullableString(3) ?? website;
                Fact("Posts (profile)", r.NullableLong(7) is { } pc ? H.N(pc) : null);
                Fact("Last active", H.E(r.NullableString(8)));
                Fact("Profile fetched", H.When(r.NullableString(9)));
                if (r.GetInt64(6) > 1) Fact("Profile versions", H.N(r.GetInt64(6)));
                if (r.NullableString(5) is { Length: > 0 } sig) Fact("Signature", $"<div class=\"signature\">{body.Render(sig)}</div>");
            }
            else Fact("Registered", H.E(registered));
        if (website is { Length: > 0 })
            Fact("Website", Uri.TryCreate(website, UriKind.Absolute, out var wu) && wu.Scheme is "http" or "https"
                ? $"<a href=\"{H.E(website)}\" rel=\"noopener noreferrer nofollow\" target=\"_blank\">{H.E(website)}</a>"
                : H.E(website));
        var total = c.Long("SELECT count(*) FROM posts WHERE author_id = $m", ("$m", id));
        var range = H.Rows(c, "SELECT min(posted_utc), max(posted_utc) FROM posts WHERE author_id = $m", r => (r.NullableString(0), r.NullableString(1)), ("$m", id))[0];
        Fact("Archived posts", H.N(total) + (total > 0 ? $" ({H.Day(range.Item1)} to {H.Day(range.Item2)}) · <a href=\"/search?author={H.U(name)}\">search them</a>" : ""));
        sb.Append("</dl>");
        var byBoard = H.Rows(c, """
            SELECT b.id, b.name, count(*) FROM posts p JOIN boards b ON b.id = p.board_id WHERE p.author_id = $m GROUP BY b.id ORDER BY 3 DESC LIMIT 10
            """, r => $"<a href=\"/board/{r.GetInt64(0)}\">{H.E(r.GetString(1))}</a> {H.N(r.GetInt64(2))}", ("$m", id));
        if (byBoard.Count > 0) sb.Append($"<p class=\"muted\">Most active in: {string.Join(", ", byBoard)}</p>");
        const int per = 25;
        var pages = H.Pages(total, per);
        page = (int)Math.Clamp(page, 1, pages);
        sb.Append("<h2>Posts, newest first</h2>");
        var pager = H.Pager($"/member/{id}", page, pages);
        sb.Append(pager).Append(PostList(H.Rows(c, "SELECT msg_id FROM posts WHERE author_id = $m ORDER BY posted_utc DESC, msg_id DESC LIMIT $n OFFSET $o",
            r => r.GetInt64(0), ("$m", id), ("$n", per), ("$o", (long)(page - 1) * per)))).Append(pager);
        return new PageResult(name, sb.ToString());
    }

    // ---- missing ----------------------------------------------------------------------------------------

    public PageResult Missing(int page)
    {
        var sb = new StringBuilder("<h1>Missing from the forum</h1>");
        sb.Append("<p class=\"muted\">Posts, topics and boards that were archived but weren't on the forum at a later check. " +
                  "<em>Possibly deleted or hidden</em>: not seen once; checked again at the next sync. <em>Deleted or hidden from my account</em>: " +
                  "confirmed by a second check. Nothing is ever removed from the archive.</p>");
        var boards = H.Rows(c, "SELECT id, name, missing_status FROM boards WHERE missing_status IS NOT NULL ORDER BY id",
            r => $"<li><a href=\"/board/{r.GetInt64(0)}\">{H.E(r.GetString(1))}</a> {H.MissingBadge(r.GetString(2))}</li>");
        if (boards.Count > 0) sb.Append($"<h2>Boards</h2><ul>{string.Concat(boards)}</ul>");
        var topics = H.Rows(c, "SELECT id, subject, missing_status, missing_since FROM topics WHERE missing_status IS NOT NULL ORDER BY missing_since DESC LIMIT 200",
            r => $"<li><a href=\"/topic/{r.GetInt64(0)}\">{H.E(r.GetString(1))}</a> {H.MissingBadge(r.GetString(2))} <span class=\"muted\">since {H.When(r.NullableString(3))}</span></li>");
        sb.Append($"<h2>Topics</h2>{(topics.Count == 0 ? "<p class=\"muted\">None.</p>" : $"<ul>{string.Concat(topics)}</ul>")}");
        var total = c.Long("SELECT count(*) FROM posts WHERE missing_status IS NOT NULL");
        const int per = 50;
        var pages = H.Pages(total, per);
        page = (int)Math.Clamp(page, 1, pages);
        sb.Append($"<h2>Posts ({H.N(total)})</h2>");
        var pager = H.Pager("/missing", page, pages);
        sb.Append(pager).Append(PostList(H.Rows(c, "SELECT msg_id FROM posts WHERE missing_status IS NOT NULL ORDER BY missing_since DESC, msg_id LIMIT $n OFFSET $o",
            r => r.GetInt64(0), ("$n", per), ("$o", (long)(page - 1) * per)))).Append(pager);
        return new PageResult("Missing", sb.ToString());
    }

    // ---- search -----------------------------------------------------------------------------------------

    public PageResult Search(SearchIndex? index, SearchQuery q, long? topic)
    {
        var sb = new StringBuilder("<h1>Search</h1>");
        var boards = H.Rows(c, "SELECT id, name, parent_id FROM boards WHERE is_redirect = 0 ORDER BY coalesce(display_order, 999999), id",
            r => (r.GetInt64(0), r.GetString(1), r.NullableLong(2)));
        string Opt(string value, string text, string? current) => $"<option value=\"{H.E(value)}\"{(value == current ? " selected" : "")}>{H.E(text)}</option>";
        sb.Append("<form class=\"search\" action=\"/search\" method=\"get\">");
        sb.Append($"<input name=\"q\" value=\"{H.E(q.Text)}\" placeholder=\"Words, &quot;a phrase&quot;, prefix*, -exclude\" autofocus> ");
        sb.Append("<select name=\"mode\">" + Opt("words", "Whole words", q.Mode) + Opt("contains", "Contains text (3+ characters)", q.Mode) + "</select> ");
        sb.Append("<select name=\"board\"><option value=\"\">All boards</option>" +
                  string.Concat(boards.Select(b => Opt(b.Item1.ToString(CultureInfo.InvariantCulture), (b.Item3 is null ? "" : "  › ") + b.Item2,
                      q.Board?.ToString(CultureInfo.InvariantCulture)))) + "</select> ");
        sb.Append($"<input name=\"author\" value=\"{H.E(q.Author)}\" placeholder=\"Author (exact name)\"> ");
        sb.Append($"<input name=\"from\" type=\"date\" value=\"{H.E(q.From)}\" title=\"From\"> <input name=\"to\" type=\"date\" value=\"{H.E(q.To)}\" title=\"To\"> ");
        sb.Append("<select name=\"order\">" + Opt("relevance", "Best match", q.Order) + Opt("newest", "Newest first", q.Order) + Opt("oldest", "Oldest first", q.Order) + "</select> ");
        if (topic is { } tp) sb.Append($"<input type=\"hidden\" name=\"topic\" value=\"{tp}\">");
        sb.Append("<button>Search</button></form>");
        if (index is null) return new PageResult("Search", sb.Append("<p>The search index is being built; try again in a minute.</p>").ToString());
        if (q.Text.Trim().Length == 0 && string.IsNullOrWhiteSpace(q.Author))
            return new PageResult("Search", sb.Append(topic is null
                ? "<p class=\"muted\">Searches the newest version of every archived post, quotes left out. " +
                  "<em>Whole words</em> ignores accents and case; <em>contains</em> finds any piece of text, e.g. part of a chemical name.</p>"
                : "<p class=\"muted\">Type something to search for in this topic.</p>").ToString());
        IReadOnlyCollection<long>? scope = q.Board is { } b ? WithChildren(b) : null;
        var res = index.Search(q with { Topic = topic }, scope);
        var hits = res.Hits;
        if (res.Error is not null) return new PageResult("Search", sb.Append($"<p>{H.E(res.Error)}</p>").ToString());
        sb.Append($"<p class=\"muted\">{H.N(res.Total)} post(s) found.</p>");
        var subjects = new Dictionary<long, string>();
        foreach (var h in hits)
        {
            if (!subjects.TryGetValue(h.TopicId, out var ts))
                subjects[h.TopicId] = ts = c.Scalar("SELECT subject FROM topics WHERE id = $t", ("$t", h.TopicId)) as string ?? $"topic {h.TopicId}";
            sb.Append($"<article class=\"hit\"><header><a class=\"subject\" href=\"/post/{h.MsgId}\">{H.E(h.Subject.Length > 0 ? h.Subject : ts)}</a> " +
                      $"<span class=\"muted\">in <a href=\"/topic/{h.TopicId}\">{H.E(ts)}</a> · {Author(h.AuthorId, h.AuthorName)} · {H.When(h.PostedUtc)}</span></header>" +
                      $"<p>{h.SnippetHtml}</p></article>");
        }
        var qs = $"/search?q={H.U(q.Text)}&mode={H.U(q.Mode)}&order={H.U(q.Order)}" + (q.Board is { } qb ? $"&board={qb}" : "") +
                 (string.IsNullOrWhiteSpace(q.Author) ? "" : $"&author={H.U(q.Author)}") + (string.IsNullOrWhiteSpace(q.From) ? "" : $"&from={H.U(q.From)}") +
                 (string.IsNullOrWhiteSpace(q.To) ? "" : $"&to={H.U(q.To)}") + (topic is { } tt ? $"&topic={tt}" : "");
        sb.Append(H.Pager(qs, q.Page, H.Pages(res.Total, q.PerPage)));
        return new PageResult("Search: " + q.Text, sb.ToString());
    }
}
